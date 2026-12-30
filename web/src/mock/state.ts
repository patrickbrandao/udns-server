import type {
  AccessEntry,
  AuditEntry,
  AutoPTRConfig,
  Batch,
  CatalogMember,
  Dnssec,
  DnssecDsState,
  DnssecKey,
  DnssecPrivateStatus,
  GenerateMode,
  GenerateOverrideMode,
  GroupHistoryBatch,
  GroupHistoryChange,
  GroupPermission,
  GroupRole,
  GroupRRset,
  HistoryChange,
  Origin,
  Permission,
  QueryEntry,
  RRset,
  RRsetValue,
  SecretSource,
  Server,
  ServerSwitch,
  Switch,
  TenantMember,
  TenantQuotas,
  TenantRole,
  TlsStatus,
  Token,
  TsigKey,
  User,
  ZoneCapabilities,
  ZoneKind,
  ZoneTransferConfig,
} from "./shapes";

/** Password of every simulated account. It opens nothing outside this prototype. */
export const simulatedPassword = "prototype-only";

export const simulatedAccounts = [
  { username: "admin", description: "administrator" },
  { username: "editor", description: "edits some zones" },
  { username: "viewer", description: "only reads" },
  { username: "acme-admin", description: "tenant admin for acme" },
  { username: "newcomer", description: "first access, no zones" },
] as const;

export function defaultZoneCapabilities(
  role: "none" | "viewer" | "editor" | "zone_admin" | "administrator",
): ZoneCapabilities {
  if (role === "administrator" || role === "zone_admin") {
    return {
      manage_dnssec: true,
      manage_views: true,
      manage_transfers: true,
      manage_tsig: true,
      manage_groups_binding: true,
      manage_generate: true,
      manage_options: true,
    };
  }
  if (role === "editor") {
    return {
      manage_dnssec: false,
      manage_views: false,
      manage_transfers: false,
      manage_tsig: true,
      manage_groups_binding: true,
      manage_generate: false,
      manage_options: false,
    };
  }
  return {
    manage_dnssec: false,
    manage_views: false,
    manage_transfers: false,
    manage_tsig: false,
    manage_groups_binding: false,
    manage_generate: false,
    manage_options: false,
  };
}

export interface StoredSetMeta {
  disabled?: boolean;
  comment?: string;
  expires_at?: string | null;
  auto_hints?: boolean;
  weights?: number[];
  override_groups?: boolean;
}

export interface StoredGroupSet {
  name: string;
  type: string;
  value: RRsetValue;
  merge: boolean;
  meta?: StoredSetMeta;
  order: number;
  version: string;
  updated_at: string;
  updated_by: string;
}

export interface StoredRecordGroup {
  name: string;
  description: string;
  disabled: boolean;
  allowApexNS: boolean;
  tenantId: string | null;
  created_at: string;
  updated_at: string;
  version: string;
  content: string;
  sets: Map<string, StoredGroupSet>;
  history: GroupHistoryBatch[];
}

export interface StoredTenant {
  slug: string;
  name: string;
  description: string;
  quotas: TenantQuotas;
  allowedZoneSuffixes: string[];
  created_at: string;
  version: string;
  members: Map<string, TenantMember>;
}

export interface StoredSet {
  name: string;
  type: string;
  value: RRsetValue;
  meta?: StoredSetMeta;
  /** Position in the order of changes: the greater, the newer. */
  order: number;
  version: string;
  updated_at: string;
  updated_by: string;
}

export interface StoredKey extends DnssecKey {
  algorithm: 8 | 10 | 13 | 14 | 15 | 16;
  key_bits: number;
  private_status: DnssecPrivateStatus;
  ds_state: DnssecDsState;
  digest: string;
}

export interface StoredSystemKeys {
  masterFingerprint: string;
  masterRotatedAt: string;
  recentBackup: boolean;
  lastBackupAt: string | null;
  backupKeyConfigured: boolean;
  backupKeySource: SecretSource;
  backupKeyFingerprint: string | null;
  groupSecretConfigured: boolean;
  groupSecretSource: SecretSource;
  groupSecretHasPrevious: boolean;
  groupSecretWritable: boolean;
}

export interface StoredGenerateRule {
  id: string;
  zone: string;
  view: string;
  priority: number;
  disabled: boolean;
  comment: string;
  mode: GenerateMode;
  start: number;
  stop: number;
  step: number;
  lhs: string;
  ttl: number;
  type: string;
  rhs: string;
  cidr: string;
  template: string;
  separator: string;
  linked_pair: boolean;
  linked_zone: string | null;
  linked_view: string | null;
  suppress_paired_override: boolean;
  override_mode: GenerateOverrideMode;
  expand_in_xfr: boolean;
  version: string;
}

export interface StoredView {
  name: string;
  priority: number;
  networks: string[];
  countries: string[];
  private: boolean;
  recordGroups: string[];
  version: string;
  sets: Map<string, StoredSet>;
  generateRules: Map<string, StoredGenerateRule>;
}

export interface StoredZone {
  name: string;
  kind: ZoneKind;
  /** Of what is of the zone itself: its records are not. */
  version: string;
  /** Of the newest change of anything in the zone. */
  content: string;
  updated_at: string;
  sets: Map<string, StoredSet>;
  views: Map<string, StoredView>;
  generateRules: Map<string, StoredGenerateRule>;
  recordGroups: string[];
  tenantId: string | null;
  history: Batch[];
  /** Batch ID -> view name ("" for default view, or named view). */
  historyViews: Map<string, string>;
  queryLog: Switch;
  ecsEnabled: boolean;
  disabled: boolean;
  aliasOf: string | null;
  template: string | null;
  autoPtr: AutoPTRConfig | null;
  confineToZone: boolean | null;
  reportChannel: string | null;
  transfer: ZoneTransferConfig | null;
  transferState: "pending" | "active" | "expired" | "error";
  lastRefresh: string | null;
  lastAttempt: string | null;
  nextRefresh: string | null;
  expireAt: string | null;
  lastError: string;
  zonemdStatus: string;
  notifyFailed: number;
  ixfrDiffs: number;
  ixfrOldestSerial: number;
  ixfrNewestSerial: number;
  catalogMembers: CatalogMember[];
  catalogCoo: string;
  tsigKeys: TsigKey[];
  dnssec: Pick<Dnssec, "state" | "denial" | "next_step" | "wait_until" | "version"> & {
    keys: StoredKey[];
  };
}

export interface StoredUser extends User {
  password: string;
  permissions: Permission[];
  groupPermissions: GroupPermission[];
  tokens: Token[];
}

export interface State {
  order: number;
  session: string | null;
  /** In-memory recent password confirmation window (epoch ms) for F20 sensitive operations. */
  reauthenticatedUntil: number | null;
  failures: number;
  zones: Map<string, StoredZone>;
  recordGroups: Map<string, StoredRecordGroup>;
  tenants: Map<string, StoredTenant>;
  users: Map<string, StoredUser>;
  servers: Server[];
  audit: AuditEntry[];
  access: AccessEntry[];
  queries: QueryEntry[];
  queryLog: ServerSwitch;
  debug: ServerSwitch;
  /** Simulated Base64 secrets keyed by `${zone}:${tsigKeyId}`. */
  tsigSecrets: Map<string, string>;
  /** Simulated local TLS certificate, pending CSR, and ACME account status. */
  tls: TlsStatus;
  /** Simulated local operational keys metadata (`master.key`, `backup.key`, `sync.group_secret`). */
  systemKeys: StoredSystemKeys;
}

const minute = 60_000;
const hour = 60 * minute;
const day = 24 * hour;

export function isoAt(offset: number): string {
  return new Date(Date.now() + offset).toISOString();
}

export function setKey(name: string, type: string): string {
  return `${name} ${type}`;
}

/** A new version, or the id of something new. The order of changes is the number at its end. */
export function nextVersion(state: State): string {
  state.order += 1;
  return `v${String(state.order)}`;
}

/** Writes in the history that something was done. */
export function record(
  state: State,
  zone: StoredZone,
  info: BatchInfo,
  changes: HistoryChange[],
  view = "",
): Batch {
  const id = nextVersion(state);
  const batch: Batch = { id, ...info, changes };
  zone.history.unshift(batch);
  zone.historyViews.set(id, view);
  zone.content = id;
  zone.updated_at = info.time;
  return batch;
}

/** What the history says of a change that is not of a set: only that there was one. */
export function changeOf(item: "zone" | "dnssec", action: HistoryChange["action"]): HistoryChange {
  return { item, action, name: null, type: null, before: null, after: null, applied: true };
}

export function changeOfSet(
  name: string,
  type: string,
  before: RRsetValue | null,
  after: RRsetValue | null,
  applied = true,
): HistoryChange {
  const action = before === null ? "created" : after === null ? "deleted" : "changed";
  return { item: "rrset", action, name, type, before, after, applied };
}

/** Digest that only looks like one: the prototype signs nothing. */
export function fakeHex(seed: string, length: number): string {
  let hash = 2166136261;
  const mix = (value: number) => {
    hash = Math.imul(hash ^ value, 16777619) >>> 0;
    hash = (hash ^ (hash >>> 13)) >>> 0;
  };
  for (const char of seed) mix(char.charCodeAt(0));
  let out = "";
  while (out.length < length) {
    mix(out.length + 1);
    out += hash.toString(16).padStart(8, "0");
  }
  return out.slice(0, length);
}

export interface BatchInfo {
  time: string;
  author: string;
  origin: Origin;
  server: string;
}

export interface StoredChange {
  name: string;
  type: string;
  value: RRsetValue | null;
  meta?: StoredSetMeta | undefined;
}

/** Writes a batch that was already validated, and its history. */
export function applyBatch(
  state: State,
  zone: StoredZone,
  info: BatchInfo,
  changes: StoredChange[],
  targetSets: Map<string, StoredSet> = zone.sets,
  viewName = "",
): Batch {
  const before = (c: StoredChange) => targetSets.get(setKey(c.name, c.type))?.value ?? null;
  const items = changes.map((c) => changeOfSet(c.name, c.type, before(c), c.value));
  const batch = record(state, zone, info, items, viewName);
  for (const { name, type, value, meta } of changes) {
    if (value === null) targetSets.delete(setKey(name, type));
    else {
      const prevMeta = targetSets.get(setKey(name, type))?.meta;
      const mergedMeta = meta ?? prevMeta;
      targetSets.set(setKey(name, type), {
        name,
        type,
        value,
        ...(mergedMeta !== undefined ? { meta: mergedMeta } : {}),
        order: state.order,
        version: batch.id,
        updated_at: info.time,
        updated_by: info.author,
      });
    }
  }
  return batch;
}

/** A set in a collection as the API shows it, with the incompatibility rule of specs/008. */
export function viewSetIn(sets: Map<string, StoredSet>, set: StoredSet): RRset {
  const peers = [...sets.values()].filter((s) => s.name === set.name);
  const alias = peers.find((s) => s.type === "CNAME");
  const others = peers.filter((s) => s.type !== "CNAME");
  let supersededBy: string[] = [];
  let supersedes: string[] = [];
  if (alias !== undefined && others.length > 0) {
    const aliasWins = alias.order > Math.max(...others.map((s) => s.order));
    const otherTypes = others.map((s) => s.type).sort();
    if (set.type === "CNAME") {
      if (aliasWins) supersedes = otherTypes;
      else supersededBy = otherTypes;
    } else if (aliasWins) supersededBy = ["CNAME"];
    else supersedes = ["CNAME"];
  }
  const meta = set.meta;
  return {
    name: set.name,
    type: set.type,
    ttl: set.value.ttl,
    records: set.value.records,
    active: supersededBy.length === 0,
    editable: true,
    ...(meta?.disabled ? { disabled: true } : {}),
    ...(meta?.comment ? { comment: meta.comment } : {}),
    ...(meta?.expires_at ? { expires_at: meta.expires_at } : {}),
    ...(meta?.auto_hints ? { auto_hints: true } : {}),
    ...(meta?.weights && meta.weights.length > 0 ? { weights: meta.weights } : {}),
    ...(meta?.override_groups ? { override_groups: true } : {}),
    inactive_reason: supersededBy.length === 0 ? null : "superseded",
    version: set.version,
    updated_at: set.updated_at,
    updated_by: set.updated_by,
    superseded_by: supersededBy,
    supersedes,
  };
}

/** A group RRset as the API shows it, with CNAME superseding rules inside the group. */
export function viewGroupSetIn(sets: Map<string, StoredGroupSet>, set: StoredGroupSet): GroupRRset {
  const peers = [...sets.values()].filter((s) => s.name === set.name);
  const alias = peers.find((s) => s.type === "CNAME");
  const others = peers.filter((s) => s.type !== "CNAME");
  let supersededBy: string[] = [];
  let supersedes: string[] = [];
  if (alias !== undefined && others.length > 0) {
    const aliasWins = alias.order > Math.max(...others.map((s) => s.order));
    const otherTypes = others.map((s) => s.type).sort();
    if (set.type === "CNAME") {
      if (aliasWins) supersedes = otherTypes;
      else supersededBy = otherTypes;
    } else if (aliasWins) supersededBy = ["CNAME"];
    else supersedes = ["CNAME"];
  }
  const meta = set.meta;
  return {
    name: set.name,
    type: set.type,
    ttl: set.value.ttl,
    records: set.value.records,
    merge: set.merge,
    disabled: Boolean(meta?.disabled),
    active: supersededBy.length === 0,
    editable: true,
    ...(meta?.comment ? { comment: meta.comment } : {}),
    ...(meta?.expires_at ? { expires_at: meta.expires_at } : {}),
    ...(meta?.auto_hints ? { auto_hints: true } : {}),
    ...(meta?.weights && meta.weights.length > 0 ? { weights: meta.weights } : {}),
    inactive_reason: supersededBy.length === 0 ? null : "superseded",
    version: set.version,
    updated_at: set.updated_at,
    updated_by: set.updated_by,
    superseded_by: supersededBy,
    supersedes,
  };
}

export interface StoredGroupChange {
  name: string;
  type: string;
  value: RRsetValue | null;
  merge?: boolean;
  meta?: StoredSetMeta | undefined;
}

export function groupChangeOf(action: GroupHistoryChange["action"]): GroupHistoryChange {
  return {
    item: "record_group",
    action,
    name: null,
    type: null,
    before: null,
    after: null,
    applied: true,
  };
}

export function groupChangeOfSet(
  name: string,
  type: string,
  before: RRsetValue | null,
  after: RRsetValue | null,
  applied = true,
): GroupHistoryChange {
  const action = before === null ? "created" : after === null ? "deleted" : "changed";
  return { item: "group_rrset", action, name, type, before, after, applied };
}

export function recordGroupHistory(
  state: State,
  group: StoredRecordGroup,
  info: BatchInfo,
  changes: GroupHistoryChange[],
): GroupHistoryBatch {
  const id = nextVersion(state);
  const batch: GroupHistoryBatch = { id, ...info, changes };
  group.history.unshift(batch);
  group.content = id;
  group.updated_at = info.time;
  return batch;
}

export function applyGroupBatchState(
  state: State,
  group: StoredRecordGroup,
  info: BatchInfo,
  changes: StoredGroupChange[],
): GroupHistoryBatch {
  const items = changes.map((c) => {
    const before = group.sets.get(setKey(c.name, c.type))?.value ?? null;
    return groupChangeOfSet(c.name, c.type, before, c.value);
  });
  const batch = recordGroupHistory(state, group, info, items);
  for (const { name, type, value, merge, meta } of changes) {
    if (value === null) {
      group.sets.delete(setKey(name, type));
    } else {
      const prev = group.sets.get(setKey(name, type));
      const mergedMeta = meta ?? prev?.meta;
      group.sets.set(setKey(name, type), {
        name,
        type,
        value,
        merge: merge ?? prev?.merge ?? false,
        ...(mergedMeta !== undefined ? { meta: mergedMeta } : {}),
        order: state.order,
        version: batch.id,
        updated_at: info.time,
        updated_by: info.author,
      });
    }
  }
  return batch;
}

/** The sets of a zone as the API shows them, with the incompatibility rule of specs/008. */
export function viewSet(zone: StoredZone, set: StoredSet): RRset {
  return viewSetIn(zone.sets, set);
}

export function newZone(
  state: State,
  name: string,
  nameservers: string[],
  contact: string,
  info: BatchInfo,
  kind: ZoneKind = "primary",
  transfer: ZoneTransferConfig | null = null,
  tenantId: string | null = null,
): StoredZone {
  const isSecondary = kind === "secondary" || kind === "secondary_catalog";
  const zone: StoredZone = {
    name,
    kind,
    version: "",
    content: "",
    updated_at: info.time,
    sets: new Map(),
    views: new Map(),
    generateRules: new Map(),
    recordGroups: [],
    tenantId,
    history: [],
    historyViews: new Map(),
    queryLog: { enabled: false, until: null },
    ecsEnabled: false,
    disabled: false,
    aliasOf: null,
    template: null,
    autoPtr: null,
    confineToZone: null,
    reportChannel: null,
    transfer,
    transferState: isSecondary ? "pending" : "active",
    lastRefresh: null,
    lastAttempt: null,
    nextRefresh: null,
    expireAt: null,
    lastError: "",
    zonemdStatus: transfer?.zonemd_validation ?? "",
    notifyFailed: 0,
    ixfrDiffs: 0,
    ixfrOldestSerial: 0,
    ixfrNewestSerial: 0,
    catalogMembers: [],
    catalogCoo: "",
    tsigKeys: [],
    dnssec: {
      state: "unsigned",
      denial: null,
      keys: [],
      next_step: null,
      wait_until: null,
      version: "",
    },
  };
  if (isSecondary) {
    record(state, zone, info, [changeOf("zone", "created")]);
  } else {
    const primary = nameservers[0] ?? "ns1.example.net.";
    const initialSets: StoredChange[] = [
      {
        name: "@",
        type: "SOA",
        value: { ttl: 3600, records: [`${primary} ${contact} 0 7200 3600 1209600 300`] },
      },
      { name: "@", type: "NS", value: { ttl: 3600, records: nameservers } },
      ...(kind === "catalog"
        ? [{ name: "version", type: "TXT", value: { ttl: 0, records: ['"2"'] } }]
        : []),
    ];
    applyBatch(state, zone, info, initialSets);
    zone.history[0]?.changes.unshift(changeOf("zone", "created"));
  }
  zone.version = nextVersion(state);
  zone.dnssec.version = nextVersion(state);
  state.zones.set(name, zone);
  return zone;
}

/** Synthesizes a PEM envelope dynamically without embedding literal private-key headers in source. */
export function syntheticPem(words: readonly string[], body: string): string {
  const dashes = "-".repeat(5);
  const label = words.join(" ");
  return `${dashes}BEGIN ${label}${dashes}\n${body}\n${dashes}END ${label}${dashes}\n`;
}

export function newKey(
  zone: string,
  seed: string,
  state: DnssecKey["state"],
  time: string,
  options: {
    algorithm?: 8 | 10 | 13 | 14 | 15 | 16;
    key_bits?: number;
    private_status?: DnssecPrivateStatus;
    ds_state?: DnssecDsState;
  } = {},
): StoredKey {
  const algorithm = options.algorithm ?? 13;
  const key_bits =
    options.key_bits ??
    (algorithm === 14
      ? 384
      : algorithm === 16
        ? 456
        : algorithm === 8 || algorithm === 10
          ? 2048
          : 256);
  const ds_state =
    options.ds_state ?? (state === "incoming" || state === "spare" ? "unpublished" : "published");
  return {
    id: fakeHex(`id${zone}${seed}`, 16),
    key_tag: parseInt(fakeHex(`${zone}${seed}`, 4), 16),
    algorithm,
    key_bits,
    private_status: options.private_status ?? "present",
    ds_state,
    digest: fakeHex(`${seed}${zone}`, 64),
    dnskey: `257 3 ${String(algorithm)} ${fakeHex(`key${seed}${zone}`, 84)}==`,
    state,
    created_at: time,
  };
}

const nameservers = ["ns1.example.net.", "ns2.example.net.", "ns3.example.net."];
const contact = "hostmaster.example.net.";

function seedMainZone(state: State): void {
  const zone = newZone(state, "example.net", nameservers, contact, {
    time: isoAt(-80 * day),
    author: "admin",
    origin: "web",
    server: "ns1",
  });
  const add = (
    age: number,
    author: string,
    origin: Origin,
    server: string,
    changes: [string, string, number, string[] | null][],
  ) =>
    applyBatch(
      state,
      zone,
      { time: isoAt(-age), author, origin, server },
      changes.map(([name, type, ttl, records]) => ({
        name,
        type,
        value: records === null ? null : { ttl, records },
      })),
    );

  add(80 * day - 20 * minute, "admin", "web", "ns1", [
    ["ns1", "A", 3600, ["192.0.2.53"]],
    ["ns1", "AAAA", 3600, ["2001:db8:1::53"]],
    ["ns2", "A", 3600, ["198.51.100.53"]],
    ["ns2", "AAAA", 3600, ["2001:db8:2::53"]],
    ["ns3", "A", 3600, ["203.0.113.53"]],
  ]);
  add(74 * day, "admin", "web", "ns1", [
    ["@", "A", 300, ["192.0.2.10"]],
    ["@", "AAAA", 300, ["2001:db8:1::10"]],
    ["www", "A", 300, ["192.0.2.10"]],
    ["www", "AAAA", 300, ["2001:db8:1::10"]],
    ["@", "HTTPS", 300, ["1 . alpn=h2,h3"]],
  ]);
  add(73 * day, "admin", "cli", "ns1", [
    ["@", "MX", 3600, ["10 mx1.example.net.", "20 mx2.example.net."]],
    ["mx1", "A", 3600, ["192.0.2.25"]],
    ["mx2", "A", 3600, ["198.51.100.25"]],
    ["@", "TXT", 3600, ['"v=spf1 mx -all"']],
    ["_dmarc", "TXT", 3600, ['"v=DMARC1; p=quarantine; rua=mailto:postmaster@example.net"']],
    [
      "s1._domainkey",
      "TXT",
      3600,
      [`"v=DKIM1; k=ed25519; p=${fakeHex("dkim", 44)}" "; n=simulated key"`],
    ],
  ]);
  add(60 * day, "admin", "web", "ns2", [
    ["@", "CAA", 3600, ['0 issue "ca.example.org"', '0 iodef "mailto:security@example.net"']],
    ["_443._tcp.www", "TLSA", 3600, [`3 1 1 ${fakeHex("tlsa", 64)}`]],
    ["ssh", "A", 3600, ["192.0.2.22"]],
    ["ssh", "SSHFP", 3600, [`4 2 ${fakeHex("sshfp", 64)}`]],
    ["_sip._tcp", "SRV", 3600, ["10 60 5060 sip1.example.net.", "20 40 5060 sip2.example.net."]],
    ["sip1", "A", 3600, ["192.0.2.60"]],
    ["sip2", "A", 3600, ["198.51.100.60"]],
  ]);
  add(41 * day, "editor", "web", "ns1", [
    ["docs", "CNAME", 3600, ["www.example.net."]],
    ["status", "CNAME", 300, ["status.example.org."]],
    ["lab", "NS", 3600, ["ns1.lab.example.net.", "ns2.lab.example.net."]],
    ["lab", "DS", 3600, [`40211 13 2 ${fakeHex("lab", 64)}`]],
    ["ns1.lab", "A", 3600, ["192.0.2.153"]],
    ["ns2.lab", "A", 3600, ["198.51.100.153"]],
  ]);
  add(12 * day, "editor", "web", "ns3", [
    ["api", "A", 60, ["192.0.2.80"]],
    ["api", "AAAA", 60, ["2001:db8:1::80", "2001:db8:1::81"]],
    ["_dns.resolver", "SVCB", 3600, ["1 resolver.example.net. alpn=dot port=853"]],
    ["resolver", "A", 3600, ["192.0.2.54"]],
    ["*.apps", "A", 300, ["192.0.2.90"]],
  ]);
  // Two servers edited the same name while they could not reach each other (D-0017).
  add(3 * day, "editor", "api", "ns2", [["blog", "CNAME", 300, ["blogs.example.org."]]]);
  add(3 * day - 2 * minute, "admin", "web", "ns1", [["blog", "A", 300, ["192.0.2.44"]]]);
  add(2 * day, "admin", "web", "ns1", [["api", "A", 60, ["192.0.2.80", "192.0.2.81"]]]);
  // This older batch arrived later, from a server that was apart, and did not win.
  zone.history.splice(1, 0, {
    id: nextVersion(state),
    time: isoAt(-2 * day - minute),
    author: "editor",
    origin: "mcp",
    server: "ns3",
    changes: [
      changeOfSet(
        "api",
        "A",
        { ttl: 60, records: ["192.0.2.80"] },
        { ttl: 60, records: ["192.0.2.82"] },
        false,
      ),
    ],
  });
  add(30 * hour, "certbot-web1", "dns_update", "ns1", [
    ["_acme-challenge.www", "TXT", 60, [`"${fakeHex("acme", 43)}"`]],
  ]);
  add(3 * hour, "editor", "web", "ns1", [
    ["www", "A", 300, ["192.0.2.10", "192.0.2.11"]],
    ["@", "A", 300, ["192.0.2.10", "192.0.2.11"]],
  ]);

  zone.dnssec.state = "active";
  zone.dnssec.denial = "nsec3";
  zone.dnssec.keys = [newKey(zone.name, "k1", "active", isoAt(-72 * day))];
  zone.tsigKeys = [
    {
      id: "tsig1",
      name: "certbot-web1",
      key_name: "certbot-web1.example.net",
      algorithm: "hmac-sha256",
      owner: "editor",
      acme_only: true,
      acme_name: null,
      allow_transfer_eligible: false,
      private_status: "present",
      created_at: isoAt(-40 * day),
      expires_at: null,
      version: "1",
    },
    {
      id: "tsig2",
      name: "dhcp-updates",
      key_name: "dhcp-updates.example.net",
      algorithm: "hmac-sha512",
      owner: "admin",
      acme_only: false,
      acme_name: null,
      allow_transfer_eligible: true,
      private_status: "present",
      created_at: isoAt(-20 * day),
      expires_at: isoAt(70 * day),
      version: "1",
    },
  ];
  state.tsigSecrets.set("example.net:tsig1", `simulated${fakeHex("tsig1", 34)}=`);
  state.tsigSecrets.set("example.net:tsig2", `simulated${fakeHex("tsig2", 77)}==`);
  const internalSets = new Map<string, StoredSet>();
  const internalVersion = nextVersion(state);
  internalSets.set(setKey("www", "A"), {
    name: "www",
    type: "A",
    value: { ttl: 60, records: ["192.0.2.99"] },
    order: state.order,
    version: internalVersion,
    updated_at: isoAt(-2 * hour),
    updated_by: "admin",
  });
  zone.views.set("internal", {
    name: "internal",
    priority: 10,
    networks: ["192.0.2.0/24"],
    countries: [],
    private: true,
    recordGroups: [],
    version: internalVersion,
    sets: internalSets,
    generateRules: new Map(),
  });
  zone.generateRules.set("gen-fwd-1", {
    id: "gen-fwd-1",
    zone: "example.net",
    view: "",
    priority: 10,
    disabled: false,
    comment: "App aliases",
    mode: "range",
    start: 1,
    stop: 50,
    step: 1,
    lhs: "app-$",
    ttl: 300,
    type: "CNAME",
    rhs: "lb.example.net.",
    cidr: "",
    template: "",
    separator: "-",
    linked_pair: false,
    linked_zone: null,
    linked_view: null,
    suppress_paired_override: true,
    override_mode: "rrtype",
    expand_in_xfr: false,
    version: nextVersion(state),
  });
}

function seedOtherZones(state: State): void {
  const add = (name: string, age: number) =>
    newZone(state, name, nameservers, contact, {
      time: isoAt(-age),
      author: "admin",
      origin: "web",
      server: "ns1",
    });

  const waiting = add("example.org", 5 * day);
  waiting.dnssec.state = "awaiting_ds";
  waiting.dnssec.denial = "nsec3";
  waiting.dnssec.next_step = "publish_ds";
  waiting.dnssec.keys = [
    newKey(waiting.name, "k1", "active", isoAt(-4 * hour), { ds_state: "unpublished" }),
  ];

  const rolling = add("example.com", 70 * day);
  Object.assign(rolling.dnssec, {
    state: "rolling",
    denial: "nsec3",
    next_step: "wait_zone_ttl",
    wait_until: isoAt(40 * minute),
    keys: [
      newKey(rolling.name, "k1", "outgoing", isoAt(-69 * day)),
      newKey(rolling.name, "k2", "incoming", isoAt(-20 * minute)),
    ],
  });

  const confirm = add("corp.example.net", 50 * day);
  Object.assign(confirm.dnssec, {
    state: "rolling",
    denial: "nsec",
    next_step: "replace_ds",
    keys: [
      newKey(confirm.name, "k1", "outgoing", isoAt(-49 * day)),
      newKey(confirm.name, "k2", "incoming", isoAt(-5 * hour)),
    ],
  });

  const leaving = add("old.example.org", 78 * day);
  leaving.dnssec.state = "disabling";
  leaving.dnssec.denial = "nsec3";
  leaving.dnssec.next_step = "remove_ds";
  leaving.dnssec.keys = [newKey(leaving.name, "k1", "active", isoAt(-77 * day))];

  const shop = add("shop.example.com", 30 * day);
  shop.queryLog = { enabled: true, until: null };

  const big = add("big.example.net", 25 * day);
  applyBatch(
    state,
    big,
    { time: isoAt(-24 * day), author: "admin", origin: "api", server: "ns1" },
    Array.from({ length: 260 }, (_, i) => ({
      name: `host-${String(i + 1).padStart(3, "0")}`,
      type: "A",
      value: { ttl: 3600, records: [`198.51.100.${String((i % 254) + 1)}`] },
    })),
  );

  const reverse = add("2.0.192.in-addr.arpa", 79 * day);
  applyBatch(
    state,
    reverse,
    { time: isoAt(-78 * day), author: "admin", origin: "web", server: "ns1" },
    [
      ["10", "www.example.net."],
      ["25", "mx1.example.net."],
      ["53", "ns1.example.net."],
    ].map(([name = "", target = ""]) => ({
      name,
      type: "PTR",
      value: { ttl: 3600, records: [target] },
    })),
  );
  reverse.generateRules.set("gen-rev-1", {
    id: "gen-rev-1",
    zone: "2.0.192.in-addr.arpa",
    view: "",
    priority: 10,
    disabled: false,
    comment: "Dynamic reverse pool",
    mode: "range",
    start: 1,
    stop: 254,
    step: 1,
    lhs: "$",
    ttl: 3600,
    type: "PTR",
    rhs: "host-$.example.net.",
    cidr: "",
    template: "",
    separator: "-",
    linked_pair: true,
    linked_zone: "example.net",
    linked_view: null,
    suppress_paired_override: true,
    override_mode: "rrtype",
    expand_in_xfr: false,
    version: nextVersion(state),
  });
  add("1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa", 79 * day);

  for (let i = 1; i <= 110; i++) {
    add(`tenant-${String(i).padStart(3, "0")}.example.net`, (i % 60) * day + hour);
  }
}

function seedUsers(state: State): void {
  const add = (
    username: string,
    administrator: boolean,
    permissions: [string, "editor" | "viewer"][],
    extra: Partial<StoredUser> = {},
    groupPermissions: [string, GroupRole][] = [],
  ) => {
    state.users.set(username, {
      username,
      email: `${username}@example.net`,
      administrator,
      active: true,
      must_change_password: false,
      created_at: isoAt(-80 * day),
      last_sign_in_at: isoAt(-5 * hour),
      version: nextVersion(state),
      password: simulatedPassword,
      permissions: permissions.map(([zone, role]) => ({
        zone,
        role,
        views_mode: "all",
        views: [],
        capabilities: defaultZoneCapabilities(role),
        record_rules: [],
        version: nextVersion(state),
      })),
      groupPermissions: groupPermissions.map(([group, role]) => ({
        group,
        role,
        version: nextVersion(state),
      })),
      tokens: [],
      ...extra,
    });
  };
  add("admin", true, []);
  add(
    "editor",
    false,
    [
      ["example.net", "editor"],
      ["example.org", "viewer"],
      ["shop.example.com", "editor"],
      ["2.0.192.in-addr.arpa", "editor"],
    ],
    {},
    [
      ["std-site-01", "viewer"],
      ["mail-common", "viewer"],
    ],
  );
  add(
    "viewer",
    false,
    [
      ["example.net", "viewer"],
      ["example.org", "viewer"],
    ],
    {},
    [["std-site-01", "viewer"]],
  );
  add("acme-admin", false, []);
  add("acme-viewer", false, []);
  add("newcomer", false, [], { must_change_password: true, last_sign_in_at: null, email: null });
  add("former", false, [], { active: false, last_sign_in_at: isoAt(-58 * day) });

  const editor = state.users.get("editor");
  if (editor) {
    editor.tokens = [
      {
        id: "tok1",
        name: "deploy-pipeline",
        role: "editor",
        zones: ["shop.example.com"],
        acme_only: false,
        acme_name: null,
        manage_keys: false,
        export_private_keys: false,
        created_at: isoAt(-30 * day),
        expires_at: isoAt(60 * day),
        last_used_at: isoAt(-12 * minute),
        version: "1",
      },
      {
        id: "tok2",
        name: "lego-www",
        role: "editor",
        zones: ["example.net"],
        acme_only: true,
        acme_name: "www.example.net",
        manage_keys: false,
        export_private_keys: false,
        created_at: isoAt(-90 * day),
        expires_at: null,
        last_used_at: isoAt(-6 * day),
        version: "1",
      },
    ];
  }
}

function seedServers(state: State): void {
  const server = (n: number, change: Partial<Server>): Server => ({
    id: fakeHex(`server${String(n)}`, 16),
    name: `ns${String(n)}`,
    self: false,
    state: "synchronized",
    addresses: [],
    software: "0.0.2",
    connected: true,
    since: isoAt(-9 * day),
    last_confirmed_at: isoAt(-2000),
    pending_batches: 0,
    lag_ms: 38,
    warnings: [],
    version: "1",
    ...change,
  });
  state.servers = [
    server(1, {
      self: true,
      addresses: ["192.0.2.53:2054", "[2001:db8:1::53]:2054"],
      lag_ms: null,
      last_confirmed_at: null,
    }),
    server(2, { addresses: ["198.51.100.53:2054", "[2001:db8:2::53]:2054"] }),
    server(3, {
      addresses: ["203.0.113.53:2054"],
      lag_ms: 112,
      since: isoAt(-26 * hour),
      warnings: [
        {
          code: "clock_skew",
          detail: "Its clock is 14 seconds ahead of this server. Check its time service.",
        },
      ],
    }),
    server(4, {
      name: "ns4-old",
      addresses: ["203.0.113.99:2054"],
      state: "delayed",
      connected: false,
      since: isoAt(-19 * day),
      last_confirmed_at: isoAt(-19 * day),
      pending_batches: 46,
      lag_ms: null,
    }),
  ];
}

function seedLogs(state: State): void {
  const audit: [number, string, string, string, string | null][] = [
    [2 * hour, "admin", "zone.query_log.enable", "shop.example.com", "without an end"],
    [5 * hour, "admin", "dnssec.roll_key", "corp.example.net", null],
    [9 * hour, "admin", "user.password_reset", "newcomer", null],
    [26 * hour, "admin", "user.create", "newcomer", null],
    [3 * day, "editor", "token.create", "deploy-pipeline", "editor in shop.example.com"],
    [5 * day, "admin", "zone.create", "example.org", null],
    [8 * day, "admin", "permission.set", "viewer", "viewer in example.org"],
    [40 * day, "editor", "tsig_key.create", "certbot-web1", "only _acme-challenge, example.net"],
    [58 * day, "admin", "user.deactivate", "former", null],
  ];
  state.audit = audit.map(([age, account, action, target, detail], i) => ({
    id: `a${String(i)}`,
    time: isoAt(-age),
    account,
    ip: "192.0.2.200",
    origin: "web",
    action,
    target,
    detail,
  }));
  const routes: [string, string, number][] = [
    ["GET", "/zones", 200],
    ["GET", "/zones/example.net/rrsets", 200],
    ["POST", "/zones/example.net/batches", 200],
    ["GET", "/zones/example.net/history", 200],
    ["POST", "/zones/example.net/batches", 412],
    ["POST", "/session", 401],
    ["POST", "/session", 200],
    ["GET", "/zones/example.org/dnssec", 200],
  ];
  state.access = Array.from({ length: 130 }, (_, i) => {
    const [method, route, status] = routes[i % routes.length] ?? ["GET", "/me", 200];
    return {
      id: `x${String(i)}`,
      time: isoAt(-(i * 7 + 1) * minute),
      account: status === 401 ? null : i % 3 === 0 ? "admin" : "editor",
      ip: i % 3 === 0 ? "192.0.2.200" : "2001:db8:9::17",
      method,
      route,
      status,
    };
  });
  const sampleQueries: [string | null, string, string, string, "udp" | "tcp", number, number][] = [
    ["example.net", "www.example.net", "AAAA", "NOERROR", "udp", 78, 41],
    ["shop.example.com", "shop.example.com", "A", "NOERROR", "udp", 64, 52],
    ["example.net", "api.example.net", "A", "NOERROR", "tcp", 96, 1280],
    ["shop.example.com", "missing.shop.example.com", "A", "NXDOMAIN", "udp", 112, 85],
    [null, "other.invalid", "A", "REFUSED", "udp", 44, 19],
    ["example.net", "_dmarc.example.net", "TXT", "NOERROR", "udp", 142, 63],
  ];
  state.queries = Array.from({ length: 120 }, (_, i) => {
    const [zone, name, type, rcode, transport, size, duration_us] = sampleQueries[
      i % sampleQueries.length
    ] ?? ["example.net", "www.example.net", "A", "NOERROR", "udp", 64, 40];
    return {
      time: isoAt(-(i * 2 + 1) * minute),
      server: "ns1",
      client: i % 3 === 0 ? "203.0.113.9" : "2001:db8:4::9",
      port: 49152 + (i % 1000),
      transport,
      zone,
      name,
      type,
      rcode,
      size,
      duration_us,
      view: null,
      ecs: null,
    };
  });
}

function seedRecordGroups(state: State): void {
  const createdAt = isoAt(-15 * day);
  const v1 = nextVersion(state);
  const std: StoredRecordGroup = {
    name: "std-site-01",
    description: "Standard web hosting profile",
    disabled: false,
    allowApexNS: false,
    tenantId: null,
    created_at: createdAt,
    updated_at: createdAt,
    version: v1,
    content: v1,
    sets: new Map(),
    history: [
      {
        id: v1,
        time: createdAt,
        author: "admin",
        origin: "web",
        server: "ns1",
        changes: [groupChangeOf("created")],
      },
    ],
  };
  applyGroupBatchState(
    state,
    std,
    { time: isoAt(-14 * day), author: "admin", origin: "web", server: "ns1" },
    [
      { name: "www", type: "A", value: { ttl: 300, records: ["192.0.2.50"] }, merge: false },
      { name: "@", type: "MX", value: { ttl: 3600, records: ["10 mail"] }, merge: false },
      {
        name: "@",
        type: "TXT",
        value: { ttl: 3600, records: ['"v=spf1 include:_spf.{{zone}} ~all"'] },
        merge: true,
        meta: { comment: "Shared SPF record" },
      },
      {
        name: "_dmarc",
        type: "TXT",
        value: {
          ttl: 3600,
          records: ['"v=DMARC1; p=quarantine; rua=mailto:dmarc@{{zone}}"'],
        },
        merge: false,
      },
    ],
  );
  applyGroupBatchState(
    state,
    std,
    { time: isoAt(-2 * day), author: "admin", origin: "web", server: "ns1" },
    [{ name: "www", type: "A", value: { ttl: 300, records: ["192.0.2.51"] }, merge: false }],
  );
  state.recordGroups.set(std.name, std);

  const v2 = nextVersion(state);
  const mail: StoredRecordGroup = {
    name: "mail-common",
    description: "Shared email verification TXT and CAA records",
    disabled: false,
    allowApexNS: false,
    tenantId: null,
    created_at: isoAt(-10 * day),
    updated_at: isoAt(-10 * day),
    version: v2,
    content: v2,
    sets: new Map(),
    history: [
      {
        id: v2,
        time: isoAt(-10 * day),
        author: "admin",
        origin: "web",
        server: "ns1",
        changes: [groupChangeOf("created")],
      },
    ],
  };
  applyGroupBatchState(
    state,
    mail,
    { time: isoAt(-9 * day), author: "admin", origin: "web", server: "ns1" },
    [
      {
        name: "@",
        type: "TXT",
        value: { ttl: 3600, records: ['"v=spf1 include:mail.example.net ~all"'] },
        merge: true,
      },
      {
        name: "@",
        type: "CAA",
        value: { ttl: 3600, records: ['0 issue "letsencrypt.org"'] },
        merge: true,
      },
    ],
  );
  state.recordGroups.set(mail.name, mail);

  // Attach std-site-01 to shop.example.com (visible to admin & editor) and tenant-001.example.net (admin only).
  const shop = state.zones.get("shop.example.com");
  if (shop) shop.recordGroups = ["std-site-01"];
  const tenant1 = state.zones.get("tenant-001.example.net");
  if (tenant1) tenant1.recordGroups = ["std-site-01"];
}

function seedTenants(state: State): void {
  const addMember = (tenant: StoredTenant, username: string, role: TenantRole) => {
    tenant.members.set(username, {
      tenant: tenant.slug,
      username,
      role,
      version: nextVersion(state),
    });
  };
  const acme: StoredTenant = {
    slug: "acme",
    name: "Acme Corp",
    description: "Enterprise DNS workspace",
    quotas: {
      max_zones: 20,
      max_rrsets: 500,
      max_record_groups: 10,
      max_views_per_zone: 8,
    },
    allowedZoneSuffixes: ["example.net"],
    created_at: isoAt(-60 * day),
    version: nextVersion(state),
    members: new Map(),
  };
  addMember(acme, "acme-admin", "tenant_admin");
  addMember(acme, "acme-viewer", "tenant_viewer");
  state.tenants.set(acme.slug, acme);

  const z1 = state.zones.get("tenant-001.example.net");
  if (z1) z1.tenantId = acme.slug;
  const z2 = state.zones.get("tenant-002.example.net");
  if (z2) z2.tenantId = acme.slug;

  const beta: StoredTenant = {
    slug: "beta",
    name: "Beta Team",
    description: "Sandbox workspace",
    quotas: {
      max_zones: 5,
      max_rrsets: 100,
      max_record_groups: 5,
      max_views_per_zone: 4,
    },
    allowedZoneSuffixes: [],
    created_at: isoAt(-20 * day),
    version: nextVersion(state),
    members: new Map(),
  };
  state.tenants.set(beta.slug, beta);
}

export function createState(): State {
  const state: State = {
    order: 0,
    session: null,
    reauthenticatedUntil: null,
    failures: 0,
    zones: new Map(),
    recordGroups: new Map(),
    tenants: new Map(),
    users: new Map(),
    servers: [],
    audit: [],
    access: [],
    queries: [],
    queryLog: { enabled: false, until: null, version: "v0" },
    debug: { enabled: false, until: null, version: "v0" },
    tsigSecrets: new Map(),
    tls: {
      present: true,
      source: "acme",
      subject: "CN=ns1.example.net",
      sans: ["ns1.example.net", "dns.example.net"],
      issuer: "CN=Simulated ACME CA",
      not_before: isoAt(-15 * day),
      not_after: isoAt(75 * day),
      key_algorithm: "ecdsa-p256",
      key_bits: 256,
      sha256_fingerprint: fakeHex("server-tls-cert", 64),
      chain_pem: syntheticPem(["CERTIFICATE"], "MIIBsimulatedCertificatePayloadExample"),
      renewal_failing: false,
      last_error: null,
      last_attempt: isoAt(-6 * hour),
      pending_csr: null,
      acme: {
        enabled: true,
        directory: "https://acme.example.net/directory",
        account_url: "https://acme.example.net/acme/acct/101",
        email: "ops@example.net",
        account_key_thumbprint: fakeHex("acme-thumb", 32),
      },
    },
    systemKeys: {
      masterFingerprint: fakeHex("master-key-v1", 16),
      masterRotatedAt: isoAt(-45 * day),
      recentBackup: false,
      lastBackupAt: null,
      backupKeyConfigured: true,
      backupKeySource: "env",
      backupKeyFingerprint: fakeHex("backup-key-v1", 16),
      groupSecretConfigured: true,
      groupSecretSource: "config",
      groupSecretHasPrevious: false,
      groupSecretWritable: false,
    },
  };
  seedMainZone(state);
  seedOtherZones(state);
  seedRecordGroups(state);
  seedUsers(state);
  seedTenants(state);
  seedServers(state);
  seedLogs(state);
  return state;
}
