import { parseIPv4, parseIPv6 } from "./ip";
import { contactAddress, contactError, contactName } from "./mailbox";
import { absolute, nameError, nameErrorIn } from "./names";

/**
 * Record types that can be edited (D-0054) and their form. The 15 core types have structured
 * fields; all other active RFC types (F8/F16) and generic RFC 3597 TYPEnnn records are edited
 * directly in RFC 1035 / RFC 3597 zone-file text format, the same form accepted by the API.
 */

type Kind = "text" | "number" | "name" | "mailbox" | "select" | "long";

export interface Field {
  key: string;
  label: string;
  kind: Kind;
  hint?: string;
  initial?: string;
  options?: { value: string; label: string }[];
  /** The field may be left empty. */
  optional?: boolean;
  /** Filled in by the server. */
  readOnly?: boolean;
  /** `zone` is the one where the record is: names without a final dot are inside it. */
  check?: (value: string, zone: string) => string | undefined;
}

export type Values = Record<string, string>;

export interface RecordType {
  type: string;
  description: string;
  fields: Field[];
  /** A set of this type has a single record. */
  single?: boolean;
}

function numberField(key: string, label: string, max: number, extra: Partial<Field> = {}): Field {
  return {
    key,
    label,
    kind: "number",
    check: (v) =>
      /^\d+$/.test(v) && Number(v) <= max
        ? undefined
        : `${label} must be a number from 0 to ${String(max)}.`,
    ...extra,
  };
}

function nameField(key: string, label: string, hint?: string): Field {
  return {
    key,
    label,
    kind: "name",
    ...(hint ? { hint } : {}),
    check: (v, zone) =>
      v === "@" || v === "." ? undefined : zone === "" ? nameError(v) : nameErrorIn(zone, v),
  };
}

function options(entries: Record<string, string>): { value: string; label: string }[] {
  return Object.entries(entries).map(([value, label]) => ({ value, label: `${value} · ${label}` }));
}

const hex: Field["check"] = (v) =>
  /^([0-9a-fA-F]{2})+$/.test(v.replace(/\s+/g, ""))
    ? undefined
    : "Enter an even number of hexadecimal digits.";

const algorithms = options({
  "8": "RSA/SHA-256",
  "10": "RSA/SHA-512",
  "13": "ECDSA P-256/SHA-256",
  "14": "ECDSA P-384/SHA-384",
  "15": "Ed25519",
  "16": "Ed448",
});

const serviceFields: Field[] = [
  numberField("priority", "Priority", 65535, { initial: "1", hint: "0 makes it an alias." }),
  nameField("target", "Target", "A single dot means the name of this record."),
  {
    key: "params",
    label: "Parameters",
    kind: "text",
    optional: true,
    hint: "For example: alpn=h2,h3 ipv4hint=192.0.2.1",
  },
];

export const recordTypes: readonly RecordType[] = [
  {
    type: "A",
    description: "IPv4 address",
    fields: [
      {
        key: "address",
        label: "IPv4 address",
        kind: "text",
        check: (v) => (parseIPv4(v) ? undefined : "Enter an IPv4 address, such as 192.0.2.1."),
      },
    ],
  },
  {
    type: "AAAA",
    description: "IPv6 address",
    fields: [
      {
        key: "address",
        label: "IPv6 address",
        kind: "text",
        check: (v) => (parseIPv6(v) ? undefined : "Enter an IPv6 address, such as 2001:db8::1."),
      },
    ],
  },
  {
    type: "CNAME",
    description: "Alias of another name",
    single: true,
    fields: [nameField("target", "Target")],
  },
  {
    type: "MX",
    description: "Mail server",
    fields: [
      numberField("preference", "Preference", 65535, {
        initial: "10",
        hint: "The lowest is tried first.",
      }),
      nameField("exchange", "Mail server"),
    ],
  },
  {
    type: "TXT",
    description: "Text",
    fields: [
      {
        key: "text",
        label: "Text",
        kind: "long",
        optional: true,
        hint: "Without quotes. Long texts are split on their own.",
      },
    ],
  },
  {
    type: "NS",
    description: "Name server",
    fields: [nameField("host", "Name server")],
  },
  {
    type: "PTR",
    description: "Name of an address",
    fields: [nameField("target", "Name")],
  },
  {
    type: "SRV",
    description: "Service location",
    fields: [
      numberField("priority", "Priority", 65535, { initial: "0" }),
      numberField("weight", "Weight", 65535, { initial: "0" }),
      numberField("port", "Port", 65535),
      nameField("target", "Target"),
    ],
  },
  {
    type: "CAA",
    description: "Certificate authorities allowed",
    fields: [
      numberField("flags", "Flags", 255, { initial: "0", hint: "128 makes it critical." }),
      {
        key: "tag",
        label: "Tag",
        kind: "select",
        initial: "issue",
        options: [
          { value: "issue", label: "issue" },
          { value: "issuewild", label: "issuewild" },
          { value: "iodef", label: "iodef" },
        ],
      },
      { key: "value", label: "Value", kind: "text", hint: "A single semicolon forbids issuing." },
    ],
  },
  {
    type: "SVCB",
    description: "Service binding",
    fields: serviceFields,
  },
  {
    type: "HTTPS",
    description: "Service binding for HTTPS",
    fields: serviceFields,
  },
  {
    type: "DS",
    description: "Signing key of a delegated zone",
    fields: [
      numberField("tag", "Key tag", 65535),
      { key: "algorithm", label: "Algorithm", kind: "select", initial: "13", options: algorithms },
      {
        key: "digestType",
        label: "Digest type",
        kind: "select",
        initial: "2",
        options: options({ "1": "SHA-1", "2": "SHA-256", "4": "SHA-384" }),
      },
      { key: "digest", label: "Digest", kind: "long", check: hex },
    ],
  },
  {
    type: "TLSA",
    description: "Certificate of a TLS service",
    fields: [
      {
        key: "usage",
        label: "Usage",
        kind: "select",
        initial: "3",
        options: options({ "0": "PKIX-TA", "1": "PKIX-EE", "2": "DANE-TA", "3": "DANE-EE" }),
      },
      {
        key: "selector",
        label: "Selector",
        kind: "select",
        initial: "1",
        options: options({ "0": "Full certificate", "1": "Public key" }),
      },
      {
        key: "matching",
        label: "Matching type",
        kind: "select",
        initial: "1",
        options: options({ "0": "Exact", "1": "SHA-256", "2": "SHA-512" }),
      },
      { key: "data", label: "Certificate data", kind: "long", check: hex },
    ],
  },
  {
    type: "SSHFP",
    description: "Fingerprint of an SSH key",
    fields: [
      {
        key: "algorithm",
        label: "Algorithm",
        kind: "select",
        initial: "4",
        options: options({ "1": "RSA", "2": "DSA", "3": "ECDSA", "4": "Ed25519", "6": "Ed448" }),
      },
      {
        key: "hash",
        label: "Fingerprint type",
        kind: "select",
        initial: "2",
        options: options({ "1": "SHA-1", "2": "SHA-256" }),
      },
      { key: "fingerprint", label: "Fingerprint", kind: "long", check: hex },
    ],
  },
  {
    type: "SOA",
    description: "Start of the zone",
    single: true,
    fields: [
      nameField("mname", "Primary name server"),
      {
        key: "rname",
        label: "Contact",
        kind: "mailbox",
        hint: "An address, or the mailbox as a name: hostmaster.example.net.",
        check: (v, zone) => (v === "@" || v === "." ? undefined : contactError(v, zone)),
      },
      numberField("serial", "Serial", 4294967295, {
        readOnly: true,
        hint: "Set by the server at each change.",
      }),
      numberField("refresh", "Refresh", 2147483647),
      numberField("retry", "Retry", 2147483647),
      numberField("expire", "Expire", 2147483647),
      numberField("minimum", "Negative answer TTL", 2147483647),
    ],
  },
];

const byType = new Map(recordTypes.map((t) => [t.type, t]));

/** Additional active RFC record types edited in zone-file text format (F8/F16, D-0054). */
export interface TextRecordType {
  type: string;
  description: string;
  single?: boolean;
}

export const additionalRecordTypes: readonly TextRecordType[] = [
  { type: "AFSDB", description: "AFS database" },
  { type: "AMTRELAY", description: "Automatic Multicast Tunneling relay" },
  { type: "APL", description: "Address prefix list" },
  { type: "AVC", description: "Application visibility and control" },
  { type: "BRID", description: "Broadcast remote ID" },
  { type: "CDNSKEY", description: "Child DNSKEY" },
  { type: "CDS", description: "Child DS" },
  { type: "CERT", description: "Certificate" },
  { type: "CSYNC", description: "Child-to-parent synchronization" },
  { type: "DHCID", description: "DHCP identifier" },
  { type: "DLV", description: "DNSSEC lookaside validation" },
  { type: "DNAME", description: "Delegation name", single: true },
  { type: "DSYNC", description: "Delegation synchronization endpoint" },
  { type: "EUI48", description: "48-bit MAC address" },
  { type: "EUI64", description: "64-bit MAC address" },
  { type: "HHIT", description: "Hierarchical host identity tag" },
  { type: "HINFO", description: "Host information" },
  { type: "HIP", description: "Host identity protocol" },
  { type: "IPSECKEY", description: "IPsec key" },
  { type: "KX", description: "Key exchanger" },
  { type: "L32", description: "32-bit locator" },
  { type: "L64", description: "64-bit locator" },
  { type: "LOC", description: "Geographic location" },
  { type: "LP", description: "Locator pointer" },
  { type: "MINFO", description: "Mailbox information" },
  { type: "NAPTR", description: "Naming authority pointer" },
  { type: "NID", description: "Node identifier" },
  { type: "OPENPGPKEY", description: "OpenPGP public key" },
  { type: "RESINFO", description: "Resolver information" },
  { type: "RP", description: "Responsible person" },
  { type: "SMIMEA", description: "S/MIME certificate association" },
  { type: "TA", description: "DNSSEC trust authority" },
  { type: "URI", description: "Uniform resource identifier" },
  { type: "WALLET", description: "Crypto wallet mapping" },
  { type: "ZONEMD", description: "Zone message digest" },
];

const additionalByType = new Map(additionalRecordTypes.map((t) => [t.type, t]));

/** All named editable RFC types: structured types first, then additional text-format types. */
export const allRecordTypes: readonly TextRecordType[] = [
  ...recordTypes.map(({ type, description, single }) => ({
    type,
    description,
    ...(single ? { single: true } : {}),
  })),
  ...additionalRecordTypes,
];

/** Server-managed DNSSEC types (non-editable, filterable in default view, forbidden in views). */
const managedDnssecTypes: ReadonlySet<string> = new Set([
  "DNSKEY",
  "RRSIG",
  "NSEC",
  "NSEC3",
  "NSEC3PARAM",
]);

/** Record types that cannot be overridden in a named view (specs/017, D-0053). */
export const viewForbiddenTypes: ReadonlySet<string> = new Set(["SOA", ...managedDnssecTypes]);

/** IANA type number -> canonical RFC mnemonic for active editable and managed DNSSEC types. */
const typeByNumber: ReadonlyMap<number, string> = new Map([
  [1, "A"],
  [2, "NS"],
  [5, "CNAME"],
  [6, "SOA"],
  [12, "PTR"],
  [13, "HINFO"],
  [14, "MINFO"],
  [15, "MX"],
  [16, "TXT"],
  [17, "RP"],
  [18, "AFSDB"],
  [28, "AAAA"],
  [29, "LOC"],
  [33, "SRV"],
  [35, "NAPTR"],
  [36, "KX"],
  [37, "CERT"],
  [39, "DNAME"],
  [42, "APL"],
  [43, "DS"],
  [44, "SSHFP"],
  [45, "IPSECKEY"],
  [46, "RRSIG"],
  [47, "NSEC"],
  [48, "DNSKEY"],
  [49, "DHCID"],
  [50, "NSEC3"],
  [51, "NSEC3PARAM"],
  [52, "TLSA"],
  [53, "SMIMEA"],
  [55, "HIP"],
  [59, "CDS"],
  [60, "CDNSKEY"],
  [61, "OPENPGPKEY"],
  [62, "CSYNC"],
  [63, "ZONEMD"],
  [64, "SVCB"],
  [65, "HTTPS"],
  [66, "DSYNC"],
  [67, "HHIT"],
  [68, "BRID"],
  [104, "NID"],
  [105, "L32"],
  [106, "L64"],
  [107, "LP"],
  [108, "EUI48"],
  [109, "EUI64"],
  [256, "URI"],
  [257, "CAA"],
  [258, "AVC"],
  [260, "AMTRELAY"],
  [261, "RESINFO"],
  [262, "WALLET"],
  [32768, "TA"],
  [32769, "DLV"],
]);

/** Non-editable DNS type numbers (meta, server-managed DNSSEC, RFC-obsoleted; D-0054). */
const nonEditableTypeNumbers: ReadonlySet<number> = new Set([
  0, 3, 4, 7, 8, 9, 10, 11, 19, 20, 21, 22, 23, 24, 25, 26, 27, 30, 31, 32, 34, 38, 40, 41, 46, 47,
  48, 50, 51, 99, 100, 101, 102, 103, 65535,
]);

/**
 * Canonicalizes a DNS record type to match backend dns.ParseType(s).String()
 * (e.g. "type1" -> "A", "TYPE39" -> "DNAME", "TYPE6" -> "SOA", "type65280" -> "TYPE65280").
 */
export function canonicalType(input: string): string {
  const norm = input.trim().toUpperCase();
  const match = /^TYPE(0|[1-9]\d{0,4})$/.exec(norm);
  if (match !== null) {
    const named = typeByNumber.get(Number(match[1]));
    if (named !== undefined) return named;
  }
  return norm;
}

/** Reports whether text uses RFC 3597 generic RDATA syntax (`\# ...`). */
export function isGenericRData(text: string): boolean {
  return /^\\#(?:\s|$)/.test(text.trim());
}

/** Reports whether type has a structured field form in RecordDialog. */
export function hasStructuredForm(type: string): boolean {
  return byType.has(type);
}

/** Reports whether type is editable by users under D-0054 (active RFC types and RFC 3597 TYPEnnn). */
export function isEditableType(type: string): boolean {
  const norm = canonicalType(type);
  if (byType.has(norm) || additionalByType.has(norm)) return true;
  const match = /^TYPE([1-9]\d{0,4})$/.exec(norm);
  if (match === null) return false;
  const num = Number(match[1]);
  if (num < 1 || num > 65534) return false;
  if (num >= 128 && num <= 255) return false;
  return !nonEditableTypeNumbers.has(num);
}

/** Validates a custom type input entered for creating a new record set. */
export function customTypeError(input: string, inNamedView: boolean): string | undefined {
  const norm = canonicalType(input);
  if (norm === "") return "Record type is required.";
  if (inNamedView && viewForbiddenTypes.has(norm)) {
    return `${norm} cannot be overridden in a view.`;
  }
  if (norm === "SOA") return "SOA cannot be added as a new record set.";
  if (!isEditableType(norm)) {
    return "Enter an active RFC record type or TYPE1–TYPE65534 (excluding meta, obsolete, and managed DNSSEC types).";
  }
  return undefined;
}

/** Validates a custom type filter input before sending ?type=... to GET /rrsets. */
export function filterTypeError(input: string, inNamedView: boolean): string | undefined {
  const norm = canonicalType(input);
  if (norm === "") return undefined;
  if (inNamedView && viewForbiddenTypes.has(norm)) {
    return `${norm} cannot be overridden in a view.`;
  }
  if (byType.has(norm) || additionalByType.has(norm) || managedDnssecTypes.has(norm)) {
    return undefined;
  }
  const match = /^TYPE([1-9]\d{0,4})$/.exec(norm);
  if (match !== null) {
    const num = Number(match[1]);
    if (num >= 1 && num <= 65535) return undefined;
  }
  return "Enter a valid DNS record type (for example DNAME, DNSKEY, or TYPE65280).";
}

export function recordType(type: string): RecordType {
  const found = byType.get(type);
  if (found !== undefined) return found;
  const known = additionalByType.get(type);
  return {
    type,
    description: known?.description ?? "Zone-file text record",
    ...(known?.single ? { single: true } : {}),
    fields: [
      {
        key: "text",
        label: "Value",
        kind: "text",
        hint: "In RFC 1035 / RFC 3597 zone-file text format.",
      },
    ],
  };
}

export function emptyValues(type: string): Values {
  return Object.fromEntries(recordType(type).fields.map((f) => [f.key, f.initial ?? ""]));
}

/** Splits a record into words, with quoted strings and escapes joined to what touches them. */
function words(text: string): string[] {
  return text.match(/(?:\\.?|[^\s"\\]|"(?:[^"\\]|\\.)*")+/g) ?? [];
}

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder();

/**
 * Parses RFC 1035 character-strings (quoted or bare whitespace-separated tokens) into
 * raw byte sequences, decoding escapes (\DDD and \X) per token so escapes never leak
 * across chunk boundaries. Returns undefined on malformed syntax.
 */
function parseCharacterStrings(text: string): Uint8Array[] | undefined {
  const chunks: Uint8Array[] = [];
  let i = 0;
  const len = text.length;

  const readEscape = (bytes: number[]): boolean => {
    if (i + 1 >= len) return false;
    const digits = text.slice(i + 1, i + 4);
    if (/^\d{3}$/.test(digits)) {
      const value = Number(digits);
      if (value > 255) return false;
      bytes.push(value);
      i += 4;
      return true;
    }
    const cp = text.codePointAt(i + 1);
    if (cp === undefined) return false;
    const ch = String.fromCodePoint(cp);
    bytes.push(...utf8Encoder.encode(ch));
    i += 1 + ch.length;
    return true;
  };

  while (i < len) {
    while (i < len && /\s/.test(text[i] ?? "")) i += 1;
    if (i >= len) break;
    const bytes: number[] = [];
    if (text[i] === '"') {
      i += 1;
      let closed = false;
      while (i < len) {
        const ch = text[i];
        if (ch === '"') {
          closed = true;
          i += 1;
          break;
        }
        if (ch === "\\") {
          if (!readEscape(bytes)) return undefined;
        } else {
          const cp = text.codePointAt(i);
          if (cp === undefined) return undefined;
          const char = String.fromCodePoint(cp);
          bytes.push(...utf8Encoder.encode(char));
          i += char.length;
        }
      }
      if (!closed) return undefined;
      if (i < len && !/\s/.test(text[i] ?? "")) return undefined;
      chunks.push(new Uint8Array(bytes));
    } else {
      while (i < len && !/\s/.test(text[i] ?? "")) {
        const ch = text[i];
        if (ch === '"') return undefined;
        if (ch === "\\") {
          if (!readEscape(bytes)) return undefined;
        } else {
          const cp = text.codePointAt(i);
          if (cp === undefined) return undefined;
          const char = String.fromCodePoint(cp);
          bytes.push(...utf8Encoder.encode(char));
          i += char.length;
        }
      }
      chunks.push(new Uint8Array(bytes));
    }
  }
  return chunks.length > 0 ? chunks : undefined;
}

/** Decodes concatenated character-string byte chunks as UTF-8. */
function decodeChunks(chunks: readonly Uint8Array[]): string {
  const total = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.length;
  }
  return utf8Decoder.decode(combined);
}

/** Encodes raw bytes as a single quoted DNS zone-file string, escaping non-printable bytes as \DDD. */
function encodeQuotedBytes(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) {
    const char = String.fromCharCode(byte);
    if (byte < 32 || byte > 126) out += `\\${String(byte).padStart(3, "0")}`;
    else out += char === '"' || char === "\\" ? `\\${char}` : char;
  }
  return `"${out}"`;
}

/** Single quoted string (such as CAA values), never split into 255-byte TXT chunks. */
export function quoteSingle(text: string): string {
  return encodeQuotedBytes(utf8Encoder.encode(text));
}

/** Quoted strings of up to 255 bytes each (RFC 1035 TXT), with bytes outside ASCII as \DDD. */
function quote(text: string): string {
  const bytes = utf8Encoder.encode(text);
  const strings: string[] = [];
  for (let start = 0; start === 0 || start < bytes.length; start += 255) {
    strings.push(encodeQuotedBytes(bytes.subarray(start, start + 255)));
  }
  return strings.join(" ");
}

/**
 * Validates and formats a zone-file TXT record preserving explicit multi-string chunk
 * boundaries and empty strings (`""`), or returns undefined when invalid or any chunk > 255 bytes.
 */
export function normalizeTxtRecord(text: string): string | undefined {
  const trimmed = text.trim();
  if (trimmed === "") return undefined;
  const chunks = parseCharacterStrings(trimmed);
  if (chunks === undefined || chunks.some((chunk) => chunk.length > 255)) return undefined;
  return chunks.map(encodeQuotedBytes).join(" ");
}

/** What the text of a record has at the place of each field, as it is written there. */
function fieldTexts(type: string, text: string): Values {
  const trimmed = text.trim();
  if (type === "TXT" || !hasStructuredForm(type)) return { text: trimmed };
  const { fields } = recordType(type);
  const parts = words(trimmed);
  return Object.fromEntries(
    // Hexadecimal data and service parameters, always at the end, may have spaces.
    fields.map(({ key }, i) => [
      key,
      i === fields.length - 1 ? parts.slice(i).join(" ") : (parts[i] ?? ""),
    ]),
  );
}

/** Reads the text of a record into the fields of its form, or returns undefined. */
export function parseRecord(type: string, text: string): Values | undefined {
  const trimmed = text.trim();
  if (trimmed === "") return undefined;
  if (!hasStructuredForm(type)) return { text: trimmed };
  const texts = fieldTexts(type, trimmed);
  const values: Values = {};
  for (const field of recordType(type).fields) {
    const value = texts[field.key] ?? "";
    if (value === "" && !field.optional) return undefined;
    if (field.kind === "mailbox") {
      values[field.key] = contactAddress(value);
    } else if (type === "TXT") {
      const chunks = parseCharacterStrings(value);
      if (chunks === undefined || chunks.some((chunk) => chunk.length > 255)) return undefined;
      values[field.key] = decodeChunks(chunks);
    } else if (field.key === "value") {
      const chunks = parseCharacterStrings(value);
      if (chunks?.length !== 1) return undefined;
      values[field.key] = decodeChunks(chunks);
    } else {
      values[field.key] = field.kind === "long" ? value.replaceAll(" ", "") : value;
    }
  }
  return values;
}

/** The records of a stored set, and every text that they have in each field. */
export interface Stored {
  records: ReadonlySet<string>;
  fields: ReadonlyMap<string, ReadonlySet<string>>;
}

export function readStored(type: string, records: readonly string[]): Stored {
  const texts = records.map((record) => fieldTexts(type, record));
  const fields = recordType(type).fields.map(
    ({ key }) => [key, new Set(texts.map((t) => t[key] ?? ""))] as const,
  );
  return { records: new Set(records), fields: new Map(fields) };
}

/**
 * Fields that nobody touched, with the text that they have in the stored records: they are
 * stored again exactly like that, and what is already stored is not refused in a change to
 * something else. `source` is the text that the values were read from.
 */
export function untouchedFields(
  type: string,
  values: Values,
  source: string | undefined,
  stored: Stored,
): Values {
  const read = source === undefined ? undefined : parseRecord(type, source);
  if (source === undefined || read === undefined) return {};
  return Object.fromEntries(
    Object.entries(fieldTexts(type, source)).filter(
      ([key, text]) => read[key] === values[key] && stored.fields.get(key)?.has(text),
    ),
  );
}

/**
 * Writes the fields of a form as the text of a record, with every name in full. The untouched
 * ones are written as they were.
 */
export function formatRecord(
  type: string,
  values: Values,
  zone: string,
  untouched: Values = {},
): string {
  if (type === "TXT") return untouched.text ?? quote(values.text ?? "");
  if (!hasStructuredForm(type)) return untouched.text ?? (values.text ?? "").trim();
  return recordType(type)
    .fields.map((field) => {
      const stored = untouched[field.key];
      if (stored !== undefined) return stored;
      const value = (values[field.key] ?? "").trim();
      if (field.kind === "name") {
        if (value === ".") return ".";
        return zone === "" ? value.toLowerCase() : absolute(value, zone);
      }
      if (field.kind === "mailbox") return contactName(value, zone);
      if (field.key === "value") return quoteSingle(value);
      if (field.kind === "long") return value.replace(/\s+/g, "").toLowerCase();
      return value;
    })
    .filter((value) => value !== "")
    .join(" ");
}

/** Problems of a form, by field. What nobody touched is not looked at. */
export function checkValues(
  type: string,
  values: Values,
  zone: string,
  untouched: Values = {},
): Record<string, string> {
  const errors: Record<string, string> = {};
  for (const field of recordType(type).fields) {
    if (field.readOnly || untouched[field.key] !== undefined) continue;
    const value = (values[field.key] ?? "").trim();
    if (value === "") {
      if (!field.optional) errors[field.key] = `${field.label} is required.`;
      continue;
    }
    const problem = field.check?.(value, zone);
    if (problem !== undefined) errors[field.key] = problem;
  }
  return errors;
}

/** Reason why the text is not a TTL, or undefined when it is one (specs/005). */
export function ttlError(text: string): string | undefined {
  return /^\d{1,10}$/.test(text.trim()) && Number(text) <= 2147483647
    ? undefined
    : "The TTL is a number of seconds from 0 to 2147483647.";
}

/** A TTL in units that people read: 3600 is "1 h". */
export function describeTtl(seconds: number): string {
  const units: [number, string][] = [
    [86400, "d"],
    [3600, "h"],
    [60, "min"],
    [1, "s"],
  ];
  const parts: string[] = [];
  let rest = seconds;
  for (const [size, unit] of units) {
    const count = Math.floor(rest / size);
    if (count > 0) parts.push(`${String(count)} ${unit}`);
    rest %= size;
  }
  return parts.length === 0 ? "0 s" : parts.join(" ");
}
