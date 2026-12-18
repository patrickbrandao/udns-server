import { parseIPv4, parseIPv6 } from "./ip";
import { contactAddress, contactError, contactName } from "./mailbox";
import { absolute, nameErrorIn } from "./names";

/**
 * Record types that can be edited (D-0045) and the form of each one. The text form of a
 * record is the one of RFC 1035 and of the RFC of its type, the same used by the API.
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
    check: (v, zone) => (v === "@" || v === "." ? undefined : nameErrorIn(zone, v)),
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

/** Record types that cannot be overridden in a named view (specs/017, D-0053). */
export const viewForbiddenTypes: ReadonlySet<string> = new Set([
  "SOA",
  "DNSKEY",
  "RRSIG",
  "NSEC",
  "NSEC3",
  "NSEC3PARAM",
]);

export function recordType(type: string): RecordType {
  const found = byType.get(type);
  if (found === undefined) throw new Error(`unknown record type ${type}`);
  return found;
}

export function emptyValues(type: string): Values {
  return Object.fromEntries(recordType(type).fields.map((f) => [f.key, f.initial ?? ""]));
}

/** Splits a record into words, with quoted strings and escapes joined to what touches them. */
function words(text: string): string[] {
  return text.match(/(?:\\.?|[^\s"\\]|"(?:[^"\\]|\\.)*")+/g) ?? [];
}

/** Bytes of a run of quoted or bare strings, as text (UTF-8). */
function unquote(text: string): string {
  const bytes: number[] = [];
  const encoder = new TextEncoder();
  const inside = text.replace(/"((?:[^"\\]|\\.)*)"\s*/g, "$1");
  const tokens = inside.match(/\\\d{3}|\\.|[^\\]+/gsu) ?? [];
  for (const token of tokens) {
    if (/^\\\d{3}$/.test(token)) bytes.push(Number(token.slice(1)) & 255);
    else bytes.push(...encoder.encode(token.startsWith("\\") ? token.slice(1) : token));
  }
  return new TextDecoder().decode(new Uint8Array(bytes));
}

/** Quoted strings of up to 255 bytes each, with bytes outside ASCII as \DDD. */
function quote(text: string): string {
  const bytes = new TextEncoder().encode(text);
  const strings: string[] = [];
  for (let start = 0; start === 0 || start < bytes.length; start += 255) {
    let out = "";
    for (const byte of bytes.subarray(start, start + 255)) {
      const char = String.fromCharCode(byte);
      if (byte < 32 || byte > 126) out += `\\${String(byte).padStart(3, "0")}`;
      else out += char === '"' || char === "\\" ? `\\${char}` : char;
    }
    strings.push(`"${out}"`);
  }
  return strings.join(" ");
}

/** What the text of a record has at the place of each field, as it is written there. */
function fieldTexts(type: string, text: string): Values {
  const trimmed = text.trim();
  if (type === "TXT") return { text: trimmed };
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
  if (text.trim() === "") return undefined;
  const texts = fieldTexts(type, text);
  const values: Values = {};
  for (const field of recordType(type).fields) {
    const value = texts[field.key] ?? "";
    if (value === "" && !field.optional) return undefined;
    if (field.kind === "mailbox") values[field.key] = contactAddress(value);
    else if (type === "TXT" || field.key === "value") values[field.key] = unquote(value);
    else values[field.key] = field.kind === "long" ? value.replaceAll(" ", "") : value;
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
  return recordType(type)
    .fields.map((field) => {
      const stored = untouched[field.key];
      if (stored !== undefined) return stored;
      const value = (values[field.key] ?? "").trim();
      if (field.kind === "name") return value === "." ? "." : absolute(value, zone);
      if (field.kind === "mailbox") return contactName(value, zone);
      if (field.key === "value") return quote(value);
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
