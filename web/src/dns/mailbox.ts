import { nameError } from "./names";

/**
 * The contact of a zone. People type an address; the SOA record has it as a name, whose first
 * label is the part before the "@" (RFC 1035, section 8). What means something in a zone file
 * is escaped in that label (section 5.1): first.last@example.net is first\.last.example.net.
 */

interface Mailbox {
  /** Bytes of the part before the "@": the first label of the name. */
  local: Uint8Array;
  /** The other labels, or undefined in a name of a single label without the final dot. */
  domain: string | undefined;
}

/** Characters that the server escapes with a backslash when it writes a name. */
const special = '."();@$\\';

/** The first label of a name: \DDD, an escaped character, or any other one that needs no escape. */
const firstLabel = /^((?:\\\d{3}|\\[ -/:-~]|[!#-'*-\-/-:<-?A-[\]-~])+)(?:\.(.*))?$/;

/** An escaped "@" belongs to a name, which then has the final dot that tells it from an address. */
function isAddress(text: string): boolean {
  return text.endsWith(".") ? /^(?:[^\\@]|\\.)*@/.test(text) : text.includes("@");
}

function splitAddress(text: string): Mailbox {
  const at = text.lastIndexOf("@");
  return { local: new TextEncoder().encode(text.slice(0, at)), domain: text.slice(at + 1) };
}

function splitName(text: string): Mailbox | undefined {
  const [, label, domain] = firstLabel.exec(text) ?? [];
  if (label === undefined) return undefined;
  const bytes = (label.match(/\\\d{3}|\\?./g) ?? []).map((c) =>
    c.length === 4 ? Number(c.slice(1)) : c.charCodeAt(c.length - 1),
  );
  return bytes.some((b) => b > 255) ? undefined : { local: Uint8Array.from(bytes), domain };
}

function escapeLabel(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => {
    const char = String.fromCharCode(byte);
    if (byte <= 32 || byte > 126) return `\\${String(byte).padStart(3, "0")}`;
    return special.includes(char) ? `\\${char}` : char;
  }).join("");
}

function sizeError({ local, domain = "" }: Mailbox, first: string): string | undefined {
  if (local.length > 63) return `${first} has at most 63 bytes in a DNS name.`;
  // The limit of a whole name, as in nameError, counting one dot between the two parts.
  return local.length + 1 + domain.replace(/\.$/, "").length > 253
    ? "The contact has at most 253 bytes in a DNS name."
    : undefined;
}

function addressError(text: string): string | undefined {
  const box = splitAddress(text);
  const local = text.slice(0, text.lastIndexOf("@"));
  if (local === "") return 'Enter the part before the "@".';
  if (/\p{Cc}/u.test(local)) return "An address cannot have control characters.";
  if (/[\s@]/.test(local) && !/^".+"$/.test(local)) {
    return 'The part before the "@" can only have spaces or another "@" in quotes.';
  }
  if (box.domain === "") return 'Enter the domain after the "@".';
  return nameError(box.domain ?? "") ?? sizeError(box, 'The part before the "@"');
}

/**
 * Whether the first label of a name has an "@" that an address could only have in quotes. It
 * comes from an address with a backslash and a final dot: a\@example.net. is not a@example.net,
 * but the mailbox "a@example" at net.
 */
function hasLooseAt({ local }: Mailbox): boolean {
  const quoted = local.length > 2 && local[0] === 34 && local.at(-1) === 34;
  return local.includes(64) && !quoted;
}

/**
 * Reason why the text is neither an address nor a mailbox as a name, or undefined. A name
 * without the final dot also has the zone, when there is one.
 */
export function contactError(text: string, zone?: string): string | undefined {
  const typed = text.trim();
  if (isAddress(typed)) return addressError(typed);
  const box = splitName(typed);
  if (box === undefined) return nameError(typed);
  const problem = box.domain ? nameError(box.domain) : undefined;
  if (problem !== undefined) return problem;
  if (hasLooseAt(box)) {
    return 'An "@" with a backslash is part of the name. Type the address itself, as in hostmaster@example.net.';
  }
  const full = box.domain === "" || box.domain?.endsWith(".");
  if (full || zone === undefined) return sizeError(box, "The first part");
  const domain = box.domain === undefined ? zone : `${box.domain}.${zone}`;
  return sizeError({ local: box.local, domain }, "The first part");
}

/** The name that the SOA record gets, to show while the contact is typed. */
export function contactPreview(text: string, zone?: string): string | undefined {
  return contactError(text, zone) === undefined ? contactName(text, zone) : undefined;
}

/**
 * Name of the contact for the SOA record, with the final dot. A name typed without it is
 * relative to the zone; without a zone, it is already the full one. What is not a contact stays
 * as it was typed.
 */
export function contactName(text: string, zone?: string): string {
  const typed = text.trim();
  const end = zone === undefined ? "." : `.${zone}.`;
  if (typed === "@" && zone !== undefined) return `${zone}.`;
  const address = isAddress(typed);
  const box = address ? splitAddress(typed) : splitName(typed);
  if (box === undefined) return typed;
  const local = escapeLabel(box.local);
  if (box.domain === undefined) return local + end;
  const domain = box.domain.toLowerCase();
  if (domain === "" || domain.endsWith(".")) return `${local}.${domain}`;
  return `${local}.${domain}${address ? "." : end}`;
}

/**
 * Address of a contact read from a SOA record. What cannot be typed as an address, such as a
 * name relative to the zone or with bytes that are not text, stays as a name.
 */
export function contactAddress(name: string): string {
  const box = splitName(name);
  if (!box?.domain?.endsWith(".")) return name;
  let local: string;
  try {
    local = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(box.local);
  } catch {
    return name;
  }
  const address = `${local}@${box.domain.slice(0, -1)}`;
  const same = contactError(address) === undefined && contactName(address) === contactName(name);
  return same ? address : name;
}
