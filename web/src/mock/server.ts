import { statusOf, type ProblemCode } from "../api/problem";
import { isInstant } from "../api/shapes";
import type { Transport } from "../api/transport";
import type {
  Account,
  CatalogMembers,
  Change,
  CloneZoneInput,
  CreatedToken,
  CreatedTsigKey,
  CreatedZones,
  Credentials,
  DnssecAction,
  DnssecOptions,
  Dnssec,
  EditResult,
  Finding,
  GroupAttachRequest,
  GroupBatchRequest,
  GroupChange,
  GroupCompositionWarning,
  GroupDetachRequest,
  GroupEditResult,
  GroupHistoryChange,
  GroupLinkResult,
  GroupRRset,
  GroupRRsetPutRequest,
  GroupTargetOutcome,
  GroupZoneImpact,
  GroupZoneLink,
  HistoryChange,
  ImportZoneInput,
  ImportZoneResult,
  NewBatch,
  NewCatalogMember,
  NewToken,
  NewTsigKey,
  NewUser,
  NewView,
  NewZones,
  NotifyResult,
  Origin,
  Page,
  PasswordChange,
  PermissionInput,
  Problem,
  RecordGroup,
  RecordGroupCreateRequest,
  RecordGroupUpdateRequest,
  RestoreTarget,
  Role,
  RRset,
  RRsetInput,
  ServerSwitch,
  ServerSwitchChange,
  Status,
  Switch,
  TransferStatus,
  User,
  UserChange,
  View,
  ViewList,
  ViewUpdate,
  Zone,
  ZoneEcsChange,
  ZoneRole,
  ZoneKind,
  ZoneOptionsChange,
  ZoneSwitchChange,
  ZoneTransferChange,
  ZoneTransferConfig,
} from "./shapes";
import { canonicalCidr, compareIPBytes, formatIPBytes, parseIPRecord } from "../dns/ip";
import { contactError, contactName } from "../dns/mailbox";
import { absolute, compareNames, nameError, relative } from "../dns/names";
import { canonicalType } from "../dns/records";
import { checkGroupChanges, checkZone, passwordProblem } from "./rules";
import { scenario } from "./scenario";
import {
  applyBatch,
  applyGroupBatchState,
  changeOf,
  changeOfSet,
  createState,
  fakeHex,
  groupChangeOf,
  groupChangeOfSet,
  isoAt,
  newKey,
  newZone,
  nextVersion,
  record,
  recordGroupHistory,
  setKey,
  viewGroupSetIn,
  viewSet,
  viewSetIn,
  type BatchInfo,
  type State,
  type StoredChange,
  type StoredGroupChange,
  type StoredGroupSet,
  type StoredRecordGroup,
  type StoredSet,
  type StoredSetMeta,
  type StoredUser,
  type StoredView,
  type StoredZone,
} from "./state";

/**
 * A simulated API with the operations that the interface uses. Its answers follow the contract, which
 * every test checks (src/test/contract.ts). Everything lives in memory: reloading the page starts
 * again.
 */

let state: State = createState();
/** Milliseconds each answer takes. Tests set it to 0. */
let latency = 150;

export const simulation = {
  reset(options: { latency?: number } = {}) {
    state = createState();
    latency = options.latency ?? latency;
    scenario.reset();
  },
  /** Ends the session, as 30 minutes without use do. */
  expireSession() {
    state.session = null;
  },
  /** Ends every DNSSEC waiting period. */
  finishWaits() {
    for (const zone of state.zones.values()) {
      if (zone.dnssec.wait_until !== null) zone.dnssec.wait_until = isoAt(-1);
    }
  },
};

const hour = 3_600_000;
const day = 24 * hour;
const pageSize = 100;

/** The names of the statuses, which the contract asks for in the title of an error. */
const titles: Record<number, string> = {
  400: "Bad Request",
  401: "Unauthorized",
  403: "Forbidden",
  404: "Not Found",
  409: "Conflict",
  412: "Precondition Failed",
  422: "Unprocessable Entity",
  428: "Precondition Required",
  429: "Too Many Requests",
  503: "Service Unavailable",
};

/** What some errors have besides the members of every one. */
interface Extra {
  errors?: Finding[];
  conflicts?: NonNullable<Problem["conflicts"]>;
  /** The item as it is now, or null when there is none. */
  current?: unknown;
  available_at?: string;
  zone_count?: number;
  zones?: { zone: string; view: string | null }[];
}

class Failure extends Error {
  readonly problem: Problem & Extra;
  constructor(
    code: ProblemCode,
    detail: string,
    extra: Extra = {},
    /** Seconds to wait before another attempt. */
    readonly wait = 1,
  ) {
    super(detail);
    const status = statusOf(code);
    const title = titles[status] ?? "";
    this.problem = { type: "about:blank", title, status, code, detail, ...extra };
  }
}

const notFound = () => new Failure("not_found", "Not found, or not visible to this account.");
const finding = (field: string | null, detail: string, index: number | null = null): Finding => ({
  index,
  field,
  name: null,
  type: null,
  detail,
});
const invalid = (field: string, detail: string, index: number | null = null) =>
  new Failure("invalid_request", detail, { errors: [finding(field, detail, index)] });

/** An answer with more than a body and the status 200. */
class Answer {
  constructor(
    readonly status: 200 | 201 | 204,
    readonly body?: unknown,
    readonly headers: Record<string, string> = {},
  ) {}
}

/** The answer about an item, with its version in the header. */
function withTag(item: { version: string } | { content_version: string }, status: 200 | 201 = 200) {
  const version = "version" in item ? item.version : item.content_version;
  return new Answer(status, item, { ETag: `"${version}"` });
}
const created = (body: CreatedZones | CreatedToken | CreatedTsigKey) => new Answer(201, body);
const nothing = new Answer(204);

interface Context {
  method: string;
  /** Decoded segments after /api/v1. */
  path: string[];
  query: URLSearchParams;
  body: unknown;
  ifMatch: string | null;
  /** The request is only for an item that does not exist. */
  ifNone: boolean;
  /** It has the header that a page of another site cannot send. */
  fromInterface: boolean;
  /** The account that the client expects the session to belong to, if sent. */
  expectedAccount: string | null;
}

function checkAccount(ctx: Context, user: StoredUser): void {
  if (ctx.expectedAccount === null) return;
  let decoded: string;
  try {
    decoded = decodeURIComponent(ctx.expectedAccount);
  } catch {
    throw new Failure("malformed_request", "The header X-UDNS-Account cannot be read.");
  }
  const want = decoded.trim().normalize("NFC").toLowerCase().normalize("NFC");
  if (want === "") {
    throw new Failure("malformed_request", "The header X-UDNS-Account is empty.");
  }
  if (want !== user.username) {
    throw new Failure("wrong_account", "Your session belongs to another account. Sign in again.");
  }
}

function currentUser(): StoredUser {
  const user = state.session === null ? undefined : state.users.get(state.session);
  if (user === undefined) {
    throw new Failure("authentication_required", "Your session has ended. Sign in again.");
  }
  return user;
}

function requireAdministrator(user: StoredUser): void {
  if (!user.administrator) {
    throw new Failure("forbidden", "Only administrators can do this.");
  }
}

function requireRecordGroupReader(user: StoredUser): void {
  if (!user.administrator && user.permissions.length === 0) {
    throw new Failure("forbidden", "You do not have access to record groups.");
  }
}

function hasAnyZoneEditor(user: StoredUser): boolean {
  return user.administrator || user.permissions.some((p) => p.role === "editor");
}

function roleIn(user: StoredUser, zone: string): Role | undefined {
  if (user.administrator) return "administrator";
  const r = user.permissions.find((p) => p.zone === zone)?.role;
  return r === undefined || r === "none" ? undefined : r;
}

function visibleZone(user: StoredUser, name: string | undefined): StoredZone {
  const zone = state.zones.get(name ?? "");
  if (zone === undefined || roleIn(user, zone.name) === undefined) throw notFound();
  return zone;
}

function requireEditor(user: StoredUser, zone: StoredZone): void {
  if (roleIn(user, zone.name) === "viewer") {
    throw new Failure("forbidden", "Your role in this zone only allows reading.");
  }
}

/** Refuses a change of an item that is not the one that was read. `current` is null without one. */
function requireMatch<T>(ctx: Context, current: T | null, versionOf: (item: T) => string): void {
  if (ctx.ifMatch === null && !ctx.ifNone) {
    throw new Failure("version_required", "Send the version you read in If-Match.");
  }
  if (ctx.ifNone ? current !== null : current === null || ctx.ifMatch !== `"${versionOf(current)}"`)
    throw new Failure("version_conflict", "It was changed after you read it.", { current });
}

const ownVersion = (item: { version: string }) => item.version;

function paginate<T>(items: T[], ctx: Context): Page<T> {
  if (scenario.get().responses === "empty") return { items: [], next_cursor: null };
  const start = Number(ctx.query.get("cursor") ?? "0");
  const end = start + pageSize;
  return {
    items: items.slice(start, end),
    next_cursor: end < items.length ? String(end) : null,
  };
}

function audit(user: StoredUser, action: string, target: string, detail: string | null = null) {
  state.audit.unshift({
    id: nextVersion(state),
    time: isoAt(0),
    account: user.username,
    ip: "192.0.2.200",
    origin: "web" satisfies Origin,
    action,
    target,
    detail,
  });
}

const byWeb = (user: StoredUser): BatchInfo => ({
  time: isoAt(0),
  author: user.username,
  origin: "web",
  server: "ns1",
});

function account(user: StoredUser): Account {
  const { username, email, administrator, must_change_password } = user;
  return { username, email, administrator, must_change_password };
}

function publicUser(user: StoredUser): User {
  const { active, created_at, last_sign_in_at, version } = user;
  return { ...account(user), active, created_at, last_sign_in_at, version };
}

function viewZone(user: StoredUser, zone: StoredZone): Zone {
  advance(zone);
  const stale = [...zone.sets.values()].filter(
    (s) =>
      s.type === "TXT" &&
      s.name.split(".")[0] === "_acme-challenge" &&
      Date.now() - Date.parse(s.updated_at) > day,
  );
  const composed =
    zone.kind === "primary" && zone.aliasOf === null
      ? composeTarget(zone, undefined)
      : { entries: [], warnings: [] };
  return {
    name: zone.name,
    kind: zone.kind,
    role: roleIn(user, zone.name) ?? "viewer",
    rrset_count: zone.sets.size,
    inactive_rrset_count: [...zone.sets.values()].filter((s) => !viewSet(zone, s).active).length,
    serial: Math.floor(Date.parse(zone.updated_at) / 1000),
    updated_at: zone.updated_at,
    dnssec: zone.dnssec.state,
    query_log: zone.queryLog,
    ecs_enabled: zone.ecsEnabled,
    disabled: zone.disabled,
    alias_of: zone.aliasOf,
    template: zone.template,
    auto_ptr: zone.autoPtr,
    confine_to_zone: zone.confineToZone,
    report_channel: zone.reportChannel,
    stale_challenges: stale.map((s) => s.name),
    content_version: zone.content,
    version: zone.version,
    ...(zone.transfer !== null ? { transfer: structuredClone(zone.transfer) } : {}),
    ...(zone.recordGroups.length > 0 ? { record_groups: [...zone.recordGroups] } : {}),
    ...(composed.warnings.length > 0 ? { group_warnings: composed.warnings } : {}),
  };
}

function viewRRsetIn(zone: StoredZone, sets: Map<string, StoredSet>, name: string, type: string) {
  const set = sets.get(setKey(name, type));
  if (set === undefined) return null;
  const view = viewSetIn(sets, set);
  if (type !== "SOA" || sets !== zone.sets) return view;
  // The serial is the time of the newest version of the zone (specs/007).
  const serial = String(Math.floor(Date.parse(zone.updated_at) / 1000));
  return {
    ...view,
    records: view.records.map((r) => r.split(" ").with(2, serial).join(" ")),
  };
}

const validViewName = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const validGroupName = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const maxViewsPerZone = 32;
const maxGroupsPerTarget = 32;
const maxViewNetworks = 1000;
const maxViewCountries = 256;

const nameSuffixTypes = new Set(["CNAME", "MX", "SRV", "NS", "PTR", "DNAME"]);

function expandGroupRecord(type: string, recordText: string, zoneName: string): string {
  // Handle escaped placeholders first via sentinel tokens.
  let out = recordText
    .replaceAll("\\{{zone_fqdn}}", "\u0000ZF\u0000")
    .replaceAll("\\{{zone}}", "\u0000Z\u0000")
    .replaceAll("{{zone_fqdn}}", `${zoneName}.`)
    .replaceAll("{{zone}}", zoneName)
    .replaceAll("\u0000ZF\u0000", "{{zone_fqdn}}")
    .replaceAll("\u0000Z\u0000", "{{zone}}");
  if (nameSuffixTypes.has(type)) {
    const parts = out.trim().split(/\s+/);
    const last = parts.at(-1);
    if (last !== undefined && last !== "." && !last.endsWith(".")) {
      parts[parts.length - 1] = last === "@" ? `${zoneName}.` : `${last}.${zoneName}.`;
      out = parts.join(" ");
    }
  }
  return out;
}

interface ComposedTarget {
  entries: RRset[];
  warnings: GroupCompositionWarning[];
}

function composeTarget(
  zone: StoredZone,
  view: StoredView | undefined,
  overrideGroup?: { name: string; sets: Map<string, StoredGroupSet> },
): ComposedTarget {
  const entries: RRset[] = [];
  const warnings: GroupCompositionWarning[] = [];
  const winning = new Map<string, RRset>();
  const blocked = new Set<string>();
  const cnameOwners = new Set<string>();
  const nonCnameOwners = new Set<string>();

  const addDirectLayer = (sets: Map<string, StoredSet>, sourceSets: Map<string, StoredSet>) => {
    const ordered = [...sets.values()].sort(
      (a, b) => compareNames(a.name, b.name) || order(a.type) - order(b.type),
    );
    for (const s of ordered) {
      const rendered = viewRRsetIn(zone, sourceSets, s.name, s.type);
      if (!rendered?.active) continue;
      const key = setKey(rendered.name, rendered.type);
      if (rendered.disabled) {
        entries.push({ ...rendered, origin: "direct" });
        if (rendered.override_groups) blocked.add(key);
        continue;
      }
      if (winning.has(key)) {
        entries.push({ ...rendered, editable: false, origin: "direct", overridden: true });
        continue;
      }
      const entry: RRset = { ...rendered, origin: "direct" };
      winning.set(key, entry);
      entries.push(entry);
      if (rendered.override_groups) blocked.add(key);
      if (rendered.type === "CNAME") cnameOwners.add(rendered.name);
      else nonCnameOwners.add(rendered.name);
    }
  };

  const addGroupLayer = (groupName: string) => {
    const g = state.recordGroups.get(groupName);
    if (g?.disabled !== false) return;
    const gSets = overrideGroup?.name === groupName ? overrideGroup.sets : g.sets;
    const ordered = [...gSets.values()].sort(
      (a, b) => compareNames(a.name, b.name) || order(a.type) - order(b.type),
    );
    for (const gs of ordered) {
      const viewG = viewGroupSetIn(gSets, gs);
      if (!viewG.active || viewG.disabled) continue;
      if (gs.name === "@" && gs.type === "SOA") continue;
      const key = setKey(gs.name, gs.type);
      const expandedRecords = gs.value.records.map((r) => expandGroupRecord(gs.type, r, zone.name));
      const baseEntry: RRset = {
        name: gs.name,
        type: gs.type,
        ttl: gs.value.ttl,
        records: expandedRecords,
        active: true,
        editable: false,
        merge: gs.merge,
        origin: "group",
        source_group: groupName,
        ...(gs.meta?.comment ? { comment: gs.meta.comment } : {}),
        ...(gs.meta?.expires_at ? { expires_at: gs.meta.expires_at } : {}),
        ...(gs.meta?.auto_hints ? { auto_hints: true } : {}),
        ...(gs.meta?.weights && gs.meta.weights.length > 0 ? { weights: gs.meta.weights } : {}),
        inactive_reason: null,
        version: gs.version,
        updated_at: gs.updated_at,
        updated_by: gs.updated_by,
        superseded_by: [],
        supersedes: [],
      };
      if (gs.type === "CNAME" && nonCnameOwners.has(gs.name)) {
        warnings.push({
          code: "cname_conflict_suppressed",
          owner: gs.name,
          type: gs.type,
          source_group: groupName,
          message: `CNAME at ${gs.name} from group ${groupName} suppressed because other record types exist at this name.`,
        });
        continue;
      }
      if (gs.type !== "CNAME" && cnameOwners.has(gs.name)) {
        warnings.push({
          code: "shadowed_by_cname",
          owner: gs.name,
          type: gs.type,
          source_group: groupName,
          message: `${gs.type} at ${gs.name} from group ${groupName} shadowed by a higher-precedence CNAME.`,
        });
        continue;
      }
      const existing = winning.get(key);
      if (existing !== undefined) {
        if (gs.merge && !blocked.has(key) && gs.type !== "CNAME" && gs.type !== "DNAME") {
          const dedup = [...new Set([...existing.records, ...expandedRecords])];
          existing.records = dedup;
          const prevFrom =
            existing.merged_from ??
            (existing.origin === "group" && existing.source_group !== undefined
              ? [existing.source_group]
              : []);
          existing.merged_from = [...new Set([...prevFrom, groupName])];
          existing.merge = true;
        } else {
          entries.push({ ...baseEntry, overridden: true });
        }
        continue;
      }
      if (blocked.has(key)) {
        entries.push({ ...baseEntry, overridden: true });
        continue;
      }
      winning.set(key, baseEntry);
      entries.push(baseEntry);
      if (gs.type === "CNAME") cnameOwners.add(gs.name);
      else nonCnameOwners.add(gs.name);
    }
  };

  if (view !== undefined) {
    addDirectLayer(view.sets, view.sets);
    for (const g of view.recordGroups) addGroupLayer(g);
  }
  addDirectLayer(zone.sets, zone.sets);
  for (const g of zone.recordGroups) addGroupLayer(g);

  // Legacy template zone fallback.
  if (zone.template !== null) {
    const tpl = state.zones.get(zone.template);
    if (tpl?.kind === "primary" && !tpl.disabled) {
      for (const s of tpl.sets.values()) {
        if (s.name === "@" && (s.type === "SOA" || s.type === "NS")) continue;
        const rendered = viewSet(tpl, s);
        if (!rendered.active || rendered.disabled) continue;
        const key = setKey(s.name, s.type);
        const tplEntry: RRset = {
          ...rendered,
          editable: false,
          origin: "template",
        };
        if (winning.has(key) || blocked.has(key)) {
          entries.push({ ...tplEntry, overridden: true });
        } else {
          winning.set(key, tplEntry);
          entries.push(tplEntry);
        }
      }
    }
  }

  // Append inactive direct sets from target.
  const targetDirect = view !== undefined ? view.sets : zone.sets;
  for (const s of targetDirect.values()) {
    const rendered = viewRRsetIn(zone, targetDirect, s.name, s.type);
    if (rendered !== null && !rendered.active) {
      entries.push({ ...rendered, origin: "direct" });
    }
  }

  entries.sort(
    (a, b) =>
      compareNames(a.name, b.name) ||
      order(a.type) - order(b.type) ||
      Number(Boolean(a.overridden)) - Number(Boolean(b.overridden)),
  );
  return { entries, warnings };
}

function validateRecordGroupList(
  raw: string[] | null | undefined,
  field = "record_groups",
): string[] {
  if (raw === null || raw === undefined) return [];
  if (raw.length > maxGroupsPerTarget) {
    const detail = `At most ${String(maxGroupsPerTarget)} record groups can be attached.`;
    throw new Failure("too_many_record_groups", detail, { errors: [finding(field, detail)] });
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (const [i, item] of raw.entries()) {
    if (!validGroupName.test(item)) {
      throw invalid(
        field,
        "Must start with a lowercase letter or digit and contain only lowercase letters, digits, hyphens and underscores.",
        i,
      );
    }
    if (seen.has(item)) {
      const detail = `Duplicate record group "${item}" in ${field}.`;
      throw new Failure("duplicate_record_group", detail, { errors: [finding(field, detail, i)] });
    }
    if (!state.recordGroups.has(item)) throw notFound();
    seen.add(item);
    out.push(item);
  }
  return out;
}

function formatStoredView(zone: StoredZone, view: StoredView): View {
  const composed = composeTarget(zone, view);
  return {
    name: view.name,
    priority: view.priority,
    networks: [...view.networks],
    countries: [...view.countries],
    private: view.private,
    sets: view.sets.size,
    inactive: [...view.sets.values()].filter((s) => !viewSetIn(view.sets, s).active).length,
    ...(view.recordGroups.length > 0 ? { record_groups: [...view.recordGroups] } : {}),
    ...(composed.warnings.length > 0 ? { group_warnings: composed.warnings } : {}),
    version: view.version,
  };
}

function targetView(
  ctx: Context,
  zone: StoredZone,
): { view?: StoredView; sets: Map<string, StoredSet> } {
  if (!ctx.query.has("view")) return { sets: zone.sets };
  const name = ctx.query.get("view") ?? "";
  if (name === "default" || !validViewName.test(name)) {
    throw new Failure(
      "malformed_request",
      "The parameter view must be a valid named view identifier.",
    );
  }
  const found = zone.views.get(name);
  if (found === undefined) throw notFound();
  return { view: found, sets: found.sets };
}

function validateViewInput(body: { priority: number; networks?: string[]; countries?: string[] }): {
  priority: number;
  networks: string[];
  countries: string[];
} {
  const findings: Finding[] = [];
  if (!Number.isInteger(body.priority) || body.priority < 1 || body.priority > 10000) {
    findings.push(finding("priority", "Must be a whole number from 1 to 10000."));
  }
  const beforeConds = findings.length;
  const rawNets = body.networks ?? [];
  const networks: string[] = [];
  if (rawNets.length > maxViewNetworks) {
    findings.push(
      finding("networks", `Must be a list of at most ${String(maxViewNetworks)} items.`),
    );
  } else {
    for (const [i, item] of rawNets.entries()) {
      const normalized = canonicalCidr(item);
      if (normalized === undefined) {
        findings.push(finding("networks", "Must be a valid IPv4 or IPv6 CIDR prefix.", i));
      } else {
        networks.push(normalized);
      }
    }
  }
  const rawCountries = body.countries ?? [];
  const countries: string[] = [];
  if (rawCountries.length > maxViewCountries) {
    findings.push(
      finding("countries", `Must be a list of at most ${String(maxViewCountries)} items.`),
    );
  } else {
    for (const [i, item] of rawCountries.entries()) {
      if (!/^[A-Za-z]{2}$/.test(item)) {
        findings.push(finding("countries", "Must be an ISO 3166-1 alpha-2 country code.", i));
      } else {
        countries.push(item.toUpperCase());
      }
    }
  }
  if (findings.length === beforeConds && networks.length === 0 && countries.length === 0) {
    findings.push(finding("networks", "At least one network or country is required."));
  }
  if (findings.length > 0) {
    throw new Failure("invalid_request", findings[0]?.detail ?? "Invalid view.", {
      errors: findings,
    });
  }
  return {
    priority: body.priority,
    networks: [...new Set(networks)].sort(),
    countries: [...new Set(countries)].sort(),
  };
}

function views(ctx: Context, user: StoredUser, zone: StoredZone, viewName?: string) {
  if (viewName === undefined) {
    if (ctx.method === "GET") {
      if (scenario.get().responses === "empty") return { items: [] } satisfies ViewList;
      const items = [...zone.views.values()]
        .sort((a, b) => a.priority - b.priority || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
        .map((v) => formatStoredView(zone, v));
      return { items } satisfies ViewList;
    }
    requireEditor(user, zone);
    const body = ctx.body as NewView;
    if (body.name === "default") {
      throw invalid("name", "The name default is reserved for the default view.");
    }
    if (!validViewName.test(body.name)) {
      throw invalid(
        "name",
        "Must start with a lowercase letter or digit and contain only lowercase letters, digits, hyphens and underscores.",
      );
    }
    const validated = validateViewInput(body);
    const recordGroups =
      body.record_groups !== undefined ? validateRecordGroupList(body.record_groups) : [];
    if (recordGroups.length > 0) requireRecordGroupReader(user);
    if (zone.views.has(body.name)) {
      const detail = "This zone already has a view with this name.";
      throw new Failure("name_in_use", detail, { errors: [finding("name", detail)] });
    }
    if (zone.views.size >= maxViewsPerZone) {
      const detail = `A zone can have at most ${String(maxViewsPerZone)} named views.`;
      throw new Failure("limit_reached", detail, { errors: [finding(null, detail)] });
    }
    const createdView: StoredView = {
      name: body.name,
      ...validated,
      private: body.private ?? false,
      recordGroups,
      version: nextVersion(state),
      sets: new Map(),
    };
    zone.views.set(createdView.name, createdView);
    audit(
      user,
      "view.create",
      `${zone.name}/${createdView.name}`,
      `priority=${String(createdView.priority)} networks=${String(createdView.networks.length)} countries=${String(createdView.countries.length)}`,
    );
    return withTag(formatStoredView(zone, createdView), 201);
  }
  if (viewName === "default" || !validViewName.test(viewName)) throw notFound();
  const existing = zone.views.get(viewName);
  if (existing === undefined) throw notFound();
  if (ctx.method === "GET") return withTag(formatStoredView(zone, existing));
  requireEditor(user, zone);
  requireMatch(ctx, formatStoredView(zone, existing), ownVersion);
  if (ctx.method === "DELETE") {
    zone.views.delete(existing.name);
    audit(user, "view.delete", `${zone.name}/${existing.name}`, null);
    return nothing;
  }
  const body = ctx.body as ViewUpdate;
  const validated = validateViewInput(body);
  if ("record_groups" in body) {
    const nextGroups = validateRecordGroupList(body.record_groups);
    if (nextGroups.length > 0) requireRecordGroupReader(user);
    existing.recordGroups = nextGroups;
  }
  existing.priority = validated.priority;
  existing.networks = validated.networks;
  existing.countries = validated.countries;
  existing.private = body.private ?? false;
  existing.version = nextVersion(state);
  audit(
    user,
    "view.update",
    `${zone.name}/${existing.name}`,
    `priority=${String(existing.priority)} networks=${String(existing.networks.length)} countries=${String(existing.countries.length)}`,
  );
  return withTag(formatStoredView(zone, existing));
}

/** The cookie of the session. A browser does not let a page read or write it. */
const cookie = (value: string, seconds: number) => ({
  "Set-Cookie": `__Host-udns-session=${value}; Path=/; Max-Age=${String(seconds)}; HttpOnly; Secure; SameSite=Strict`,
});

function session(ctx: Context): Answer {
  if (ctx.method === "DELETE") {
    state.session = null;
    return new Answer(204, undefined, cookie("", 0));
  }
  const { username, password } = ctx.body as Credentials;
  if (state.failures >= 5) {
    throw new Failure("too_many_attempts", "Too many failed attempts.", {}, 900);
  }
  const user = state.users.get(username.trim().toLowerCase());
  if (!user?.active || user.password !== password) {
    state.failures += 1;
    throw new Failure("invalid_credentials", "The user name or the password is wrong.");
  }
  state.failures = 0;
  state.session = user.username;
  user.last_sign_in_at = isoAt(0);
  return new Answer(200, account(user), cookie("simulated", 86_400));
}

function me(ctx: Context, user: StoredUser): Account {
  if (ctx.path[1] === "password") {
    const { current_password, new_password } = ctx.body as PasswordChange;
    if (current_password !== user.password) {
      throw invalid("current_password", "The current password is wrong.");
    }
    const problem = passwordProblem(user.username, new_password);
    if (problem !== undefined) throw invalid("new_password", problem);
    if (new_password === current_password) {
      throw invalid("new_password", "Choose a password you were not using.");
    }
    user.password = new_password;
    user.must_change_password = false;
    audit(user, "password.change", user.username);
  }
  return account(user);
}

function zones(ctx: Context, user: StoredUser) {
  if (ctx.method === "GET") {
    const search = (ctx.query.get("search") ?? "").trim().toLowerCase();
    const visible = [...state.zones.values()]
      .filter((z) => roleIn(user, z.name) !== undefined && z.name.includes(search))
      .filter((z) => ctx.query.get("query_log") !== "true" || z.queryLog.enabled)
      .sort((a, b) => a.name.localeCompare(b.name, "en", { numeric: true }));
    const page = paginate(visible, ctx);
    return { ...page, items: page.items.map((z) => viewZone(user, z)) };
  }
  requireAdministrator(user);
  return created({ items: createZones(ctx.body as NewZones, user) });
}

function validateTimerBounds(cfg: {
  minimum_refresh?: number;
  min_refresh?: number;
  max_refresh?: number;
  min_retry?: number;
  max_retry?: number;
  min_expire?: number;
  max_expire?: number;
}): void {
  if (
    cfg.minimum_refresh !== undefined &&
    (!Number.isInteger(cfg.minimum_refresh) ||
      cfg.minimum_refresh < 0 ||
      cfg.minimum_refresh > 86400)
  ) {
    throw invalid("transfer", "minimum_refresh must be an integer from 0 to 86400.");
  }
  const effMinRefresh = Math.max(cfg.min_refresh ?? 0, cfg.minimum_refresh ?? 0);
  const pairs: [string, number | undefined, string, number | undefined][] = [
    ["min_refresh", cfg.min_refresh, "max_refresh", cfg.max_refresh],
    ["min_retry", cfg.min_retry, "max_retry", cfg.max_retry],
    ["min_expire", cfg.min_expire, "max_expire", cfg.max_expire],
  ];
  for (const [minName, minVal, maxName, maxVal] of pairs) {
    for (const [name, val] of [
      [minName, minVal],
      [maxName, maxVal],
    ] as const) {
      if (val !== undefined && (!Number.isInteger(val) || val < 0 || val > 31536000)) {
        throw invalid("transfer", `${name} must be an integer from 0 to 31536000.`);
      }
    }
    const effectiveMin = minName === "min_refresh" ? effMinRefresh : (minVal ?? 0);
    if (effectiveMin > 0 && maxVal !== undefined && maxVal > 0 && effectiveMin > maxVal) {
      throw invalid("transfer", `${minName} cannot be greater than ${maxName}.`);
    }
  }
}

function collectTransferTsigKeyNames(cfg: ZoneTransferConfig | null | undefined): string[] {
  if (cfg === null || cfg === undefined) return [];
  const names: string[] = [];
  const add = (value: string | undefined) => {
    const trimmed = value?.trim() ?? "";
    if (trimmed !== "") names.push(trimmed);
  };
  for (const r of cfg.allow_transfer ?? []) for (const k of r.tsig_key_names ?? []) add(k);
  for (const t of cfg.also_notify ?? []) add(t.tsig_key_name);
  for (const p of cfg.primaries ?? []) add(p.tsig_key_name);
  for (const r of cfg.allow_notify ?? []) for (const k of r.tsig_key_names ?? []) add(k);
  for (const gp of cfg.group_profiles ?? []) {
    for (const r of gp.allow_transfer ?? []) for (const k of r.tsig_key_names ?? []) add(k);
    for (const p of gp.primaries ?? []) add(p.tsig_key_name);
    for (const r of gp.allow_notify ?? []) for (const k of r.tsig_key_names ?? []) add(k);
  }
  return names;
}

function hasTransferTsigKey(cfg: ZoneTransferConfig | null | undefined): boolean {
  return collectTransferTsigKeyNames(cfg).length > 0;
}

function validateTransferTsigKeys(
  zone: StoredZone,
  cfg: ZoneTransferConfig | null | undefined,
): void {
  const names = collectTransferTsigKeyNames(cfg);
  if (names.length === 0) return;
  const allowed = new Set<string>();
  const addZoneKeys = (z: StoredZone) => {
    for (const k of z.tsigKeys) {
      if (k.acme_only || (k.rules?.length ?? 0) > 0) {
        continue;
      }
      allowed.add(k.key_name.trim().toLowerCase().replace(/\.$/, ""));
    }
  };
  addZoneKeys(zone);
  if (zone.kind === "secondary" && zone.transfer?.owner_catalog) {
    const catName = zone.transfer.owner_catalog.trim().toLowerCase().replace(/\.$/, "");
    const catZone = state.zones.get(catName);
    if (catZone?.kind === "secondary_catalog") {
      addZoneKeys(catZone);
    }
  }
  for (const rawName of names) {
    const normalized = rawName.trim().toLowerCase().replace(/\.$/, "");
    if (!allowed.has(normalized)) {
      throw invalid(
        "transfer",
        "Every TSIG key in transfer configuration must belong to this zone and not be restricted to ACME or granular rules.",
      );
    }
  }
}

function validateAclRules(
  rules: { cidrs?: string[]; tsig_key_names?: string[] }[] | undefined,
  kindLabel: string,
): void {
  for (const rule of rules ?? []) {
    const cidrs = rule.cidrs ?? [];
    for (const cidr of cidrs) {
      if (canonicalCidr(cidr) === undefined) {
        throw invalid("transfer", `"${cidr}" is not a valid CIDR prefix.`);
      }
    }
    const tsigKeys = (rule.tsig_key_names ?? []).filter((k) => k.trim() !== "");
    if (cidrs.length === 0 && tsigKeys.length === 0) {
      throw invalid("transfer", `Every ${kindLabel} rule requires at least one CIDR or TSIG key.`);
    }
  }
}

function validateTransferConfig(kind: ZoneKind, cfg: ZoneTransferConfig | null | undefined): void {
  if (cfg === null || cfg === undefined) return;
  const isSecondary = kind === "secondary" || kind === "secondary_catalog";
  validateAclRules(cfg.allow_transfer, "allow_transfer");
  validateAclRules(cfg.allow_notify, "allow_notify");
  for (const target of cfg.also_notify ?? []) {
    if (target.address.trim() === "") {
      throw invalid("transfer", "Every NOTIFY target requires an address.");
    }
  }
  for (const primary of cfg.primaries ?? []) {
    if (primary.address.trim() === "") {
      throw invalid("transfer", "Every primary endpoint requires an address.");
    }
  }
  if (isSecondary && cfg.update_forwarding?.enabled) {
    const cidrs = cfg.update_forwarding.allow_cidrs ?? [];
    for (const cidr of cidrs) {
      if (canonicalCidr(cidr) === undefined) {
        throw invalid("transfer", `"${cidr}" is not a valid CIDR prefix.`);
      }
    }
    if (cidrs.length === 0 && !cfg.update_forwarding.require_tsig) {
      throw invalid(
        "transfer",
        "DNS UPDATE forwarding requires at least one allow_cidrs entry or require_tsig=true.",
      );
    }
  }
  validateTimerBounds(cfg);
  for (const profile of cfg.group_profiles ?? []) {
    if (profile.group.trim() === "") {
      throw invalid("transfer", "Every catalog group profile requires a group name.");
    }
    validateAclRules(profile.allow_transfer, "allow_transfer");
    validateAclRules(profile.allow_notify, "allow_notify");
    validateTimerBounds(profile);
  }
}

/** Creates all the zones, or none. */
function createZones(body: NewZones, user: StoredUser): Zone[] {
  const kind: ZoneKind = body.kind ?? "primary";
  const isSecondary = kind === "secondary" || kind === "secondary_catalog";
  const names = body.names.map((name) => name.trim().toLowerCase().replace(/\.$/, ""));
  for (const [i, name] of names.entries()) {
    const problem = nameError(name);
    if (problem !== undefined) throw invalid("names", problem, i);
  }
  const nameservers = body.nameservers ?? [];
  const contact = body.contact ?? "";
  if (!isSecondary) {
    if (nameservers.length === 0) throw invalid("nameservers", "Enter at least one name server.");
    for (const [i, server] of nameservers.entries()) {
      const problem = nameError(server);
      if (problem !== undefined) throw invalid("nameservers", `${server}: ${problem}`, i);
    }
    const badContact = contactError(contact);
    if (badContact !== undefined) throw invalid("contact", badContact);
    // The API has the contact as it is in the SOA record: only people type an address.
    if (contactName(contact) !== contact) {
      throw invalid("contact", "Enter the contact as a name, such as hostmaster.example.net.");
    }
  } else {
    const primaries = body.transfer?.primaries ?? [];
    if (primaries.length === 0) {
      throw invalid("transfer", "At least one primary server is required for a secondary zone.");
    }
    if (hasTransferTsigKey(body.transfer)) {
      throw invalid(
        "transfer",
        "Every TSIG key in transfer configuration must belong to this zone and not be restricted to ACME.",
      );
    }
    validateTransferConfig(kind, body.transfer);
  }
  const existing = names.flatMap((name, i) =>
    state.zones.has(name) ? [finding("names", `The zone ${name} already exists.`, i)] : [],
  );
  if (existing[0] !== undefined) {
    throw new Failure("zone_exists", existing[0].detail, { errors: existing });
  }
  return names.map((name) => {
    const zone = newZone(
      state,
      name,
      nameservers,
      contact,
      byWeb(user),
      kind,
      body.transfer === undefined || body.transfer === null ? null : structuredClone(body.transfer),
    );
    audit(user, "zone.create", name);
    return viewZone(user, zone);
  });
}

/** Pretends that somebody else saved the same record sets a moment ago. */
function interfere(
  user: StoredUser,
  zone: StoredZone,
  changes: Change[],
  sets: Map<string, StoredSet>,
): void {
  const author = user.username === "admin" ? "editor" : "admin";
  const info: BatchInfo = { time: isoAt(0), author, origin: "api", server: "ns2" };
  applyBatch(
    state,
    zone,
    info,
    changes.map((change) => {
      const { name, type } = change;
      const value = sets.get(setKey(name, type))?.value;
      const ttl = value?.ttl === 900 ? 600 : 900;
      const own = change.op === "put" ? change.records : [];
      return { name, type, value: { ttl, records: value?.records ?? own } };
    }),
    sets,
  );
}

const wasEqual = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

/** What sets would become, without what would stay as it is. */
function changesOf(sets: Map<string, StoredSet>, wanted: Iterable<StoredChange>): HistoryChange[] {
  return [...wanted].flatMap(({ name, type, value }) => {
    const before = sets.get(setKey(name, type))?.value ?? null;
    return wasEqual(before, value) ? [] : [changeOfSet(name, type, before, value)];
  });
}

/** Writes changes that were already checked, or says in a dry run what there would be. */
function edit(
  ctx: Context,
  user: StoredUser,
  zone: StoredZone,
  changes: HistoryChange[],
  problems: Finding[],
  sets: Map<string, StoredSet> = zone.sets,
  metaByKey?: Map<string, StoredSetMeta>,
): EditResult {
  if (ctx.query.get("dry_run") === "true") {
    return { batch: null, changes, problems, warnings: [], content_version: zone.content };
  }
  if (problems.length > 0) {
    const detail = "The zone would not be valid with these changes.";
    throw new Failure("invalid_zone", detail, { errors: problems });
  }
  if (changes.length === 0) {
    return { batch: null, changes, problems, warnings: [], content_version: zone.content };
  }
  const { id } = applyBatch(
    state,
    zone,
    byWeb(user),
    changes.map((c) => {
      const name = c.name ?? "";
      const type = c.type ?? "";
      const meta = metaByKey?.get(setKey(name, type));
      return { name, type, value: c.after, ...(meta !== undefined ? { meta } : {}) };
    }),
    sets,
  );
  return { batch: id, changes, problems, warnings: [], content_version: zone.content };
}

/**
 * Canonically orders A (4B) and AAAA (16B) records by unsigned big-endian IP bytes and aligns
 * weights in lockstep, mirroring backend `dns.ParseRRset` and `dns.AlignWeights` (D3-01).
 */
function canonicalizeIPChange(
  type: string,
  records: readonly string[],
  weights: readonly number[] | undefined,
): { records: string[]; weights?: number[] } {
  if (type !== "A" && type !== "AAAA") {
    return {
      records: [...records],
      ...(weights !== undefined ? { weights: [...weights] } : {}),
    };
  }
  const items = records.map((rec, i) => {
    const bytes = parseIPRecord(type, rec);
    return {
      bytes,
      text: bytes === undefined ? rec : formatIPBytes(type, bytes),
      weight: weights?.[i],
    };
  });
  if (items.some((item) => item.bytes === undefined)) {
    return {
      records: [...records],
      ...(weights !== undefined ? { weights: [...weights] } : {}),
    };
  }
  items.sort((a, b) => compareIPBytes(a.bytes ?? [], b.bytes ?? []));
  return {
    records: items.map((item) => item.text),
    ...(weights?.length === records.length
      ? { weights: items.map((item) => item.weight ?? 0) }
      : weights !== undefined
        ? { weights: [...weights] }
        : {}),
  };
}

function validatePutMeta(
  c: Extract<Change, { op: "put" }>,
  view: StoredView | undefined,
  index: number | null,
): void {
  const at = (field: string, detail: string) =>
    new Failure("invalid_request", detail, {
      errors: [{ index, field, name: c.name, type: c.type, detail }],
    });
  if (c.expires_at !== undefined && c.expires_at !== null) {
    if (view !== undefined) throw at("expires_at", "Is not supported in named views.");
    if (
      c.expires_at.length > 40 ||
      !c.expires_at.endsWith("Z") ||
      !isInstant(c.expires_at) ||
      /^0001-01-01T00:00:00(\.0+)?Z$/.test(c.expires_at)
    ) {
      throw at("expires_at", "Must be an instant in UTC, such as 2026-01-31T12:00:00Z, or null.");
    }
  }
  if (c.weights && c.weights.length > 0) {
    if (view !== undefined) throw at("weights", "Is not supported in named views.");
    if (c.type !== "A" && c.type !== "AAAA") {
      throw at("weights", "Weighted round robin supports only A and AAAA.");
    }
    if (c.weights.length !== c.records.length) {
      throw at("weights", "Weights count must match records count.");
    }
    if (c.weights.some((w) => !Number.isInteger(w) || w < 1 || w > 4294967295)) {
      throw at("weights", "Candidate weight must be greater than zero.");
    }
  }
}

function applyChanges(
  ctx: Context,
  user: StoredUser,
  zone: StoredZone,
  view: StoredView | undefined,
  sets: Map<string, StoredSet>,
  changes: Change[],
  singleSet = false,
): EditResult {
  const wanted: StoredChange[] = changes.map((c) => {
    if (c.op === "delete") return { name: c.name, type: c.type, value: null };
    const prev = sets.get(setKey(c.name, c.type))?.meta ?? {};
    const nextMeta: StoredSetMeta = { ...prev };
    if (c.disabled !== undefined) nextMeta.disabled = c.disabled;
    if (c.comment === null || c.comment === "") delete nextMeta.comment;
    else if (c.comment !== undefined) nextMeta.comment = c.comment;
    if (c.expires_at === null) delete nextMeta.expires_at;
    else if (c.expires_at !== undefined) nextMeta.expires_at = c.expires_at;
    if (c.auto_hints !== undefined) nextMeta.auto_hints = c.auto_hints;
    if (c.override_groups !== undefined) {
      if (c.override_groups) nextMeta.override_groups = true;
      else delete nextMeta.override_groups;
    }
    const explicitWeights =
      c.weights !== undefined && c.weights !== null && c.weights.length > 0 ? c.weights : undefined;
    const canonical = canonicalizeIPChange(c.type, c.records, explicitWeights);
    if (c.weights === null || c.weights?.length === 0) {
      delete nextMeta.weights;
    } else if (canonical.weights !== undefined) {
      nextMeta.weights = canonical.weights;
    } else if (
      nextMeta.weights !== undefined &&
      nextMeta.weights.length !== canonical.records.length
    ) {
      delete nextMeta.weights;
    }
    return {
      name: c.name,
      type: c.type,
      value: { ttl: c.ttl ?? 3600, records: canonical.records },
      meta: nextMeta,
    };
  });
  const metaMap = new Map<string, StoredSetMeta>();
  for (const w of wanted) {
    if (w.meta !== undefined) metaMap.set(setKey(w.name, w.type), w.meta);
  }
  const effectiveChanges = wanted.flatMap((w) => {
    const existing = sets.get(setKey(w.name, w.type));
    const before = existing?.value ?? null;
    const prevMeta = existing?.meta ?? {};
    const metaChanged = w.meta !== undefined && !wasEqual(prevMeta, w.meta);
    return !metaChanged && wasEqual(before, w.value)
      ? []
      : [changeOfSet(w.name, w.type, before, w.value)];
  });
  const checkedProblems = checkZone(zone, changes, view);
  const problems = singleSet
    ? checkedProblems.map((p) => ({ ...p, index: null }))
    : checkedProblems;
  return edit(ctx, user, zone, effectiveChanges, problems, sets, metaMap);
}

function batches(ctx: Context, user: StoredUser, zone: StoredZone): EditResult {
  requireEditor(user, zone);
  const { view, sets } = targetView(ctx, zone);
  const { changes } = ctx.body as NewBatch;
  if (changes.length < 1 || changes.length > 1000) {
    throw invalid("changes", "A batch has from 1 to 1000 changes.");
  }
  for (const [index, c] of changes.entries()) {
    if (c.op === "put") validatePutMeta(c, view, index);
  }
  if (scenario.get().conflictNext && ctx.query.get("dry_run") !== "true") {
    scenario.set({ conflictNext: false });
    interfere(user, zone, changes, sets);
  }
  const conflicts = changes.flatMap((change, index) => {
    const current = viewRRsetIn(zone, sets, change.name, change.type);
    if ((current?.version ?? null) === change.version) return [];
    return [{ index, name: change.name, type: change.type, current }];
  });
  if (conflicts.length > 0) {
    throw new Failure("version_conflict", "Some records changed after you read them.", {
      conflicts,
    });
  }
  return applyChanges(ctx, user, zone, view, sets, changes);
}

function singleRrset(
  ctx: Context,
  user: StoredUser,
  zone: StoredZone,
  rawName: string,
  rawType: string,
) {
  const { view, sets } = targetView(ctx, zone);
  const setName = rawName.toLowerCase();
  const setType = canonicalType(rawType);
  const current = viewRRsetIn(zone, sets, setName, setType);
  if (ctx.method === "GET") {
    if (current === null) throw notFound();
    return withTag(current);
  }
  requireEditor(user, zone);
  if (ctx.method === "DELETE") {
    if (current === null) throw notFound();
    requireMatch(ctx, current, ownVersion);
    applyChanges(
      ctx,
      user,
      zone,
      view,
      sets,
      [{ op: "delete", name: setName, type: setType, version: current.version }],
      true,
    );
    return nothing;
  }
  if (ctx.method === "PUT") {
    requireMatch(ctx, current, ownVersion);
    const body = ctx.body as RRsetInput;
    const change: Extract<Change, { op: "put" }> = {
      op: "put",
      name: setName,
      type: setType,
      version: current?.version ?? null,
      records: body.records,
      ...(body.ttl !== undefined ? { ttl: body.ttl } : {}),
      ...(body.disabled !== undefined ? { disabled: body.disabled } : {}),
      ...(body.comment !== undefined ? { comment: body.comment } : {}),
      ...(body.expires_at !== undefined ? { expires_at: body.expires_at } : {}),
      ...(body.auto_hints !== undefined ? { auto_hints: body.auto_hints } : {}),
      ...(body.sync_ptr !== undefined ? { sync_ptr: body.sync_ptr } : {}),
      ...(body.weights !== undefined ? { weights: body.weights } : {}),
      ...(body.override_groups !== undefined ? { override_groups: body.override_groups } : {}),
    };
    validatePutMeta(change, view, null);
    return withTag(applyChanges(ctx, user, zone, view, sets, [change], true));
  }
  throw new Failure("route_not_found", "The API has no such path.");
}

function rrsets(ctx: Context, zone: StoredZone) {
  const { view, sets } = targetView(ctx, zone);
  const name = ctx.query.get("name")?.toLowerCase();
  const search = (ctx.query.get("search") ?? "").toLowerCase();
  const type = ctx.query.get("type") ?? "";
  const includeInherited = ctx.query.get("include_inherited") === "true";
  if (includeInherited) {
    const composed = composeTarget(zone, view);
    const list = composed.entries
      .filter((s) => name === undefined || s.name === name)
      .filter((s) => s.name.includes(search) && (type === "" || s.type === type))
      .filter((v) => ctx.query.get("active") !== "false" || !v.active);
    return paginate(list, ctx);
  }
  const list = [...sets.values()]
    .filter((s) => name === undefined || s.name === name)
    .filter((s) => s.name.includes(search) && (type === "" || s.type === type))
    .sort((a, b) => compareNames(a.name, b.name) || order(a.type) - order(b.type))
    .flatMap((s) => viewRRsetIn(zone, sets, s.name, s.type) ?? [])
    .filter((v) => ctx.query.get("active") !== "false" || !v.active);
  return paginate(list, ctx);
}

const typeOrder = ["SOA", "NS", "DS", "A", "AAAA", "CNAME", "MX", "TXT"];
function order(type: string): number {
  const index = typeOrder.indexOf(type);
  return index < 0 ? typeOrder.length + type.charCodeAt(0) : index;
}

/** The history has no serial, which each server sets. */
function withoutSerial<T extends StoredChange["value"]>(type: string | null, value: T): T {
  if (type !== "SOA" || value === null) return value;
  return { ...value, records: value.records.map((r) => r.split(" ").with(2, "0").join(" ")) };
}

function history(ctx: Context, zone: StoredZone) {
  const name = ctx.query.get("name")?.trim().toLowerCase();
  const type = ctx.query.get("type");
  const items = zone.history.flatMap((batch) => {
    const changes = batch.changes.filter(
      (c) => (name === undefined || c.name === name) && (type === null || c.type === type),
    );
    const shown = changes.map((c) => ({
      ...c,
      before: withoutSerial(c.type, c.before),
      after: withoutSerial(c.type, c.after),
    }));
    return changes.length === 0 ? [] : [{ ...batch, changes: shown }];
  });
  return paginate(items, ctx);
}

/** The values that a restoration asks for, by set. */
function restored(zone: StoredZone, body: RestoreTarget): Map<string, StoredChange> {
  const position = zone.history.findIndex((b) => b.id === body.batch);
  const batch = zone.history[position];
  if (batch === undefined) throw notFound();
  const wanted = new Map<string, StoredChange>();
  const want = ({ name, type }: HistoryChange, value: StoredChange["value"]) => {
    if (name !== null && type !== null) wanted.set(setKey(name, type), { name, type, value });
  };
  if (body.scope === "instant") {
    // Undo every later batch, from the newest to the oldest.
    for (const later of zone.history.slice(0, position)) {
      for (const c of later.changes.filter((item) => item.applied)) want(c, c.before);
    }
    return wanted;
  }
  for (const c of batch.changes) {
    if (body.scope === "rrset" && (c.name !== body.name || c.type !== body.type)) continue;
    want(c, body.value === "after" ? c.after : c.before);
  }
  if (wanted.size === 0) throw notFound();
  return wanted;
}

function restore(ctx: Context, user: StoredUser, zone: StoredZone): EditResult {
  requireEditor(user, zone);
  const body = ctx.body as RestoreTarget;
  if (ctx.query.get("dry_run") !== "true") {
    requireMatch(ctx, viewZone(user, zone), (z) => z.content_version);
  }
  const changes = changesOf(zone.sets, restored(zone, body).values());
  const asBatch = changes.map(({ name, type, after }): Change => {
    const set = { name: name ?? "", type: type ?? "" };
    return after === null
      ? { op: "delete", ...set, version: "" }
      : { op: "put", ...set, version: null, ...after };
  });
  return edit(ctx, user, zone, changes, checkZone(zone, asBatch));
}

/** Moves the DNSSEC process forward when a waiting period has ended (specs/006). */
function advance(zone: StoredZone): void {
  const { dnssec } = zone;
  if (dnssec.wait_until === null || Date.parse(dnssec.wait_until) > Date.now()) return;
  dnssec.wait_until = null;
  if (dnssec.state === "disabling") {
    Object.assign(dnssec, { state: "unsigned", denial: null, keys: [], next_step: null });
  } else if (dnssec.next_step === "wait_zone_ttl") {
    dnssec.next_step = "replace_ds";
  } else {
    dnssec.state = "active";
    dnssec.next_step = null;
    dnssec.keys = dnssec.keys.slice(1).map((k) => ({ ...k, state: "active" }));
  }
  const server = { time: isoAt(0), author: "", origin: "server", server: "ns1" } as const;
  dnssec.version = record(state, zone, server, [changeOf("dnssec", "changed")]).id;
}

/** What an administrator can do now: confirm only what is not waiting. */
function allowedActions({ state: current, next_step }: StoredZone["dnssec"]): DnssecAction[] {
  switch (current) {
    case "unsigned":
      return ["enable"];
    case "awaiting_ds":
      return ["confirm-ds", "set-denial", "disable"];
    case "active":
      return ["roll-key", "set-denial", "disable"];
    case "rolling":
      if (next_step === "replace_ds") return ["confirm-ds", "cancel"];
      return next_step === "wait_zone_ttl" ? ["cancel"] : [];
    case "disabling":
      return next_step === "remove_ds" ? ["confirm-ds-removed", "cancel"] : [];
  }
}

function viewDnssec(zone: StoredZone): Dnssec {
  advance(zone);
  const { state: current, denial, keys, next_step, wait_until, version } = zone.dnssec;
  const allowed = allowedActions(zone.dnssec);
  // The DS records the registrar has to have: during replace_ds, both new and current (specs/006).
  const published: { key: StoredZone["dnssec"]["keys"][number]; use: "current" | "new" }[] = [];
  if (current === "rolling") {
    const incoming = keys.filter((k) => k.state === "incoming");
    const outgoing = keys.filter((k) => k.state === "outgoing");
    if (next_step === "replace_ds") {
      published.push(
        ...incoming.map((key) => ({ key, use: "new" as const })),
        ...outgoing.map((key) => ({ key, use: "current" as const })),
      );
    } else if (next_step === "wait_zone_ttl") {
      published.push(...outgoing.map((key) => ({ key, use: "current" as const })));
    } else {
      published.push(...incoming.map((key) => ({ key, use: "current" as const })));
    }
  } else if (current !== "disabling") {
    published.push(
      ...keys.filter((k) => k.state === "active").map((key) => ({ key, use: "current" as const })),
    );
  }
  const warnings: Finding[] = [];
  if (
    (zone.name === "ip6.arpa" || zone.name.endsWith(".ip6.arpa")) &&
    denial !== "nsec" &&
    (allowed.includes("enable") || allowed.includes("set-denial"))
  ) {
    warnings.push(
      finding(
        "denial",
        "In a zone of ip6.arpa, NSEC3 takes many times the memory of NSEC. Use NSEC: the names of such a zone are easy to list in any case.",
      ),
    );
  }
  return {
    state: current,
    denial,
    next_denial: null,
    next_step,
    wait_until,
    allowed_actions: allowed,
    keys: keys.map(({ key_tag, dnskey, state: keyState, created_at }) => ({
      key_tag,
      dnskey,
      state: keyState,
      created_at,
    })),
    ds: published.map(({ key: { key_tag, digest }, use }) => ({
      key_tag,
      algorithm: 13,
      digest_type: 2,
      digest,
      use,
      record: `${String(key_tag)} 13 2 ${digest}`,
    })),
    warnings,
    version,
  };
}

function dnssec(ctx: Context, user: StoredUser, zone: StoredZone, action?: string) {
  const view = viewDnssec(zone);
  if (action === undefined) return withTag(view);
  requireAdministrator(user);
  requireMatch(ctx, view, ownVersion);
  const body = ctx.body as DnssecOptions;
  const current = zone.dnssec;
  if (!view.allowed_actions.some((a) => a === action)) {
    const confirms = action === "confirm-ds" || action === "confirm-ds-removed";
    if (confirms && current.wait_until !== null) {
      throw new Failure("dnssec_waiting", "Resolvers may still have the old answers.", {
        available_at: current.wait_until,
      });
    }
    throw new Failure("dnssec_wrong_state", "The zone is not in the right state for this action.");
  }
  const wait = isoAt((body.ds_ttl ?? 86400) * 1000);
  switch (action as DnssecAction) {
    case "enable":
      current.state = "awaiting_ds";
      current.next_step = "publish_ds";
      current.denial = body.denial ?? "nsec3";
      current.keys = [newKey(zone.name, nextVersion(state), "active", isoAt(0))];
      break;
    case "confirm-ds":
      if (current.state === "awaiting_ds") {
        current.state = "active";
        current.next_step = null;
      } else {
        current.next_step = "wait_ds_ttl";
        current.wait_until = wait;
      }
      break;
    case "roll-key": {
      const longest = Math.max(...[...zone.sets.values()].map((s) => s.value.ttl));
      current.state = "rolling";
      current.next_step = "wait_zone_ttl";
      current.wait_until = isoAt(longest * 1000);
      current.keys = [
        ...current.keys.map((k) => ({ ...k, state: "outgoing" as const })),
        newKey(zone.name, nextVersion(state), "incoming", isoAt(0)),
      ];
      break;
    }
    case "cancel":
      current.state = "active";
      current.next_step = null;
      current.wait_until = null;
      current.keys = current.keys.slice(0, 1).map((k) => ({ ...k, state: "active" }));
      break;
    case "disable":
      current.state = "disabling";
      current.next_step = "remove_ds";
      break;
    case "confirm-ds-removed":
      current.next_step = "wait_ds_ttl";
      current.wait_until = wait;
      break;
    case "set-denial":
      if (body.denial === undefined) throw invalid("denial", "Choose nsec3 or nsec.");
      current.denial = body.denial;
      break;
  }
  const what = view.state === "unsigned" ? "created" : "changed";
  current.version = record(state, zone, byWeb(user), [changeOf("dnssec", what)]).id;
  audit(user, `dnssec.${action.replaceAll("-", "_")}`, zone.name);
  return withTag(viewDnssec(zone));
}

const listLimit = 100;

/** What an account or a zone may have only once, and up to a limit. */
function checkNewName(items: { name: string }[], name: string, taken: string): void {
  if (items.some((item) => item.name === name)) {
    throw new Failure("name_in_use", taken, { errors: [finding("name", taken)] });
  }
  if (items.length >= listLimit) {
    const detail = "The limit of 100 was reached. Delete one first.";
    throw new Failure("limit_reached", detail, { errors: [finding(null, detail)] });
  }
}

function tsigKeys(ctx: Context, user: StoredUser, zone: StoredZone, id?: string) {
  requireEditor(user, zone);
  if (ctx.method === "GET") return paginate(zone.tsigKeys, ctx);
  if (ctx.method === "DELETE") {
    const key = zone.tsigKeys.find((k) => k.id === id);
    if (key === undefined) throw notFound();
    requireMatch(ctx, key, ownVersion);
    zone.tsigKeys = zone.tsigKeys.filter((k) => k !== key);
    audit(user, "tsig_key.delete", key.name);
    return nothing;
  }
  const body = ctx.body as NewTsigKey;
  const problem = nameError(body.name);
  if (problem !== undefined) throw invalid("name", problem);
  checkNewName(zone.tsigKeys, body.name, "This zone already has a key with this name.");
  if (body.acme_name !== null && !isInside(body.acme_name, [zone.name])) {
    throw invalid("acme_name", "Must be a name of this zone, or null.");
  }
  const key = {
    ...body,
    id: nextVersion(state),
    key_name: `${body.name}.${zone.name}`,
    owner: user.username,
    created_at: isoAt(0),
    version: nextVersion(state),
  };
  zone.tsigKeys = [...zone.tsigKeys, key];
  audit(user, "tsig_key.create", key.name);
  return created({ tsig_key: key, secret: `simulated${fakeHex(key.id, 34)}=` });
}

/** Whether a complete name is of one of some zones. */
function isInside(name: string, zoneNames: string[]): boolean {
  const full = absolute(`${name}.`.replace(/\.\.$/, "."), "");
  return zoneNames.some((zone) => relative(full, zone) !== undefined);
}

const rank: Record<Role, number> = { viewer: 0, editor: 1, zone_admin: 2, administrator: 3 };

function tokens(ctx: Context, user: StoredUser, id?: string) {
  if (ctx.method === "GET") return paginate(user.tokens, ctx);
  if (ctx.method === "DELETE") {
    const token = user.tokens.find((t) => t.id === id);
    if (token === undefined) throw notFound();
    requireMatch(ctx, token, ownVersion);
    user.tokens = user.tokens.filter((t) => t !== token);
    audit(user, "token.delete", token.name);
    return nothing;
  }
  const body = ctx.body as NewToken;
  if (body.name.trim() === "") throw invalid("name", "Enter a name.");
  checkNewName(user.tokens, body.name, "You already have a token with this name.");
  const noZone = (body.zones ?? []).findIndex((zone) => roleIn(user, zone) === undefined);
  if (noZone >= 0 || (body.zones ?? []).some((zone) => !state.zones.has(zone))) {
    throw invalid("zones", "There is no such zone.", Math.max(noZone, 0));
  }
  if (body.acme_only && body.role !== "editor") {
    throw invalid("role", "A token restricted to ACME challenges has the role editor.");
  }
  if (body.acme_name !== null && (!body.acme_only || nameError(body.acme_name) !== undefined)) {
    throw invalid("acme_name", "Must be a complete name, or null.");
  }
  const reach =
    body.zones === null
      ? [user.administrator ? ("administrator" as const) : undefined]
      : body.zones.map((z) => roleIn(user, z));
  const own: Role[] =
    body.zones === null && !user.administrator
      ? user.permissions
          .map((p) => p.role)
          .filter((r): r is Exclude<ZoneRole, "none"> => r !== "none")
      : [];
  const best = [...reach, ...own].filter((r): r is Role => r !== undefined);
  if (best.length === 0 || best.every((r) => rank[r] < rank[body.role])) {
    throw invalid("role", "A token cannot do more than your account in these zones.");
  }
  const token = {
    ...body,
    id: nextVersion(state),
    created_at: isoAt(0),
    last_used_at: null,
    version: nextVersion(state),
  };
  user.tokens = [...user.tokens, token];
  audit(user, "token.create", token.name);
  return created({ token, secret: `simulated-${fakeHex(token.id, 40)}` });
}

function users(ctx: Context, admin: StoredUser, rest: string[]) {
  requireAdministrator(admin);
  const [username, section, zoneName] = rest;
  if (username === undefined) {
    if (ctx.method === "GET") {
      const all = [...state.users.values()].sort((a, b) => a.username.localeCompare(b.username));
      return paginate(all.map(publicUser), ctx);
    }
    const body = ctx.body as NewUser;
    const name = body.username.trim().toLowerCase();
    if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(name)) {
      throw invalid("username", "Use letters, digits, dots, hyphens and underscores.");
    }
    if (state.users.has(name)) {
      const detail = `The account ${name} already exists.`;
      throw new Failure("user_exists", detail, { errors: [finding("username", detail)] });
    }
    const problem = passwordProblem(name, body.password);
    if (problem !== undefined) throw invalid("password", problem);
    const added: StoredUser = {
      username: name,
      email: body.email,
      administrator: body.administrator,
      active: true,
      must_change_password: true,
      created_at: isoAt(0),
      last_sign_in_at: null,
      version: nextVersion(state),
      password: body.password,
      permissions: [],
      tokens: [],
    };
    state.users.set(name, added);
    audit(admin, "user.create", name);
    return withTag(publicUser(added), 201);
  }
  const user = state.users.get(username);
  if (user === undefined) throw notFound();
  if (section === "permissions") return permissions(ctx, admin, user, zoneName);
  if (ctx.method === "GET") return withTag(publicUser(user));

  requireMatch(ctx, publicUser(user), ownVersion);
  const change = (ctx.body ?? {}) as UserChange;
  const others = [...state.users.values()].some((u) => u !== user && u.administrator && u.active);
  const leaves =
    ctx.method === "DELETE" || change.administrator === false || change.active === false;
  if (user.administrator && user.active && leaves && !others) {
    throw new Failure(
      "last_administrator",
      "This is the last active administrator. Make another account an administrator first.",
    );
  }
  if (ctx.method === "DELETE") {
    state.users.delete(user.username);
    audit(admin, "user.delete", user.username);
    return nothing;
  }
  if (change.password !== undefined) {
    if (user === admin) {
      throw invalid("password", "Change your own password in your account, with the current one.");
    }
    const problem = passwordProblem(user.username, change.password);
    if (problem !== undefined) throw invalid("password", problem);
    user.password = change.password;
    user.must_change_password = true;
    audit(admin, "user.password_reset", user.username);
  } else {
    Object.assign(user, change);
    audit(admin, "user.update", user.username);
  }
  user.version = nextVersion(state);
  return withTag(publicUser(user));
}

function permissions(ctx: Context, admin: StoredUser, user: StoredUser, zoneName?: string) {
  if (ctx.method === "GET") return paginate(user.permissions, ctx);
  if (zoneName === undefined || !state.zones.has(zoneName)) throw notFound();
  const current = user.permissions.find((p) => p.zone === zoneName) ?? null;
  const others = user.permissions.filter((p) => p !== current);
  if (ctx.method === "DELETE") {
    if (current === null) throw notFound();
    requireMatch(ctx, current, ownVersion);
    user.permissions = others;
    audit(admin, "permission.delete", user.username, current.zone);
    return nothing;
  }
  requireMatch(ctx, current, ownVersion);
  const { role } = ctx.body as PermissionInput;
  const permission = { zone: zoneName, role, version: nextVersion(state) };
  user.permissions = [...others, permission].sort((a, b) => a.zone.localeCompare(b.zone));
  audit(admin, "permission.set", user.username, `${role} in ${zoneName}`);
  return withTag(permission);
}

/** How something that turns itself off is now. */
function viewSwitch({ enabled, until: end }: Switch): Switch {
  const over = end !== null && Date.parse(end) <= Date.now();
  return enabled && !over ? { enabled, until: end } : { enabled: false, until: null };
}

function status(user: StoredUser): Status {
  const { server } = scenario.get();
  const total = state.servers.length - 1;
  const warnings: Status["warnings"] = scenario.get().warning
    ? [{ code: "backup_disabled", detail: "No copy of the data is being made." }]
    : [];
  const hasCountryViews = [...state.zones.values()].some((z) =>
    [...z.views.values()].some((v) => v.countries.length > 0),
  );
  if (user.administrator && hasCountryViews) {
    warnings.push({
      code: "geoip_unavailable",
      detail:
        "Country views are configured, but no GeoIP database is loaded. Country conditions will not match.",
    });
  }
  return {
    server: "ns1",
    state: server,
    since: isoAt(-25 * 60_000),
    peers_total: total,
    peers_connected: server === "isolated" ? 0 : server === "partial" ? total - 1 : total,
    pending_batches: server === "synchronized" ? 0 : 17,
    missing_secrets: 0,
    query_log: viewSwitch(state.queryLog),
    debug: viewSwitch(state.debug),
    geoip: { configured: false, loaded: false, updated_at: null },
    warnings,
  };
}

function servers(ctx: Context, user: StoredUser, id?: string) {
  requireAdministrator(user);
  if (ctx.method === "GET") {
    const { server } = scenario.get();
    const list = state.servers.map((s) => {
      if (s.self) return { ...s, state: server };
      if (server !== "isolated" || !s.connected) return s;
      return {
        ...s,
        state: "partial" as const,
        connected: false,
        lag_ms: null,
        pending_batches: 17,
      };
    });
    return paginate(list, ctx);
  }
  const target = state.servers.find((s) => s.id === id);
  if (target === undefined) throw notFound();
  if (target.self) {
    throw new Failure("own_server", "A server cannot retire itself. Use another one.");
  }
  requireMatch(ctx, target, ownVersion);
  state.servers = state.servers.filter((s) => s !== target);
  audit(user, "server.retire", target.name);
  return nothing;
}

/** End of something that stays on for at most 72 hours (specs/014). */
function until(hours: number | null): string | null {
  if (hours === null) return null;
  if (!Number.isInteger(hours) || hours < 1 || hours > 72) {
    throw invalid("hours", "Choose from 1 to 72 hours.");
  }
  return isoAt(hours * hour);
}

function serverSwitch(ctx: Context, user: StoredUser, what: "debug" | "queryLog") {
  requireAdministrator(user);
  const view = (): ServerSwitch => ({ ...state[what], ...viewSwitch(state[what]) });
  if (ctx.method === "PUT") {
    requireMatch(ctx, view(), ownVersion);
    const { enabled, hours } = ctx.body as ServerSwitchChange;
    if (enabled && hours === null) throw invalid("hours", "Choose from 1 to 72 hours.");
    state[what] = {
      enabled,
      until: enabled ? until(hours) : null,
      version: nextVersion(state),
    };
    const action = what === "debug" ? "debug" : "query_log";
    audit(user, `${action}.${enabled ? "enable" : "disable"}`, "ns1");
  }
  return withTag(view());
}

function zoneRoutes(ctx: Context, user: StoredUser, name: string | undefined, rest: string[]) {
  const zone = visibleZone(user, name);
  const [section, extra, third] = rest;
  switch (section) {
    case undefined:
      if (ctx.method === "DELETE") {
        requireAdministrator(user);
        requireMatch(ctx, viewZone(user, zone), ownVersion);
        state.zones.delete(zone.name);
        for (const u of state.users.values()) {
          u.permissions = u.permissions.filter((p) => p.zone !== zone.name);
        }
        audit(user, "zone.delete", zone.name);
        return nothing;
      }
      return withTag(viewZone(user, zone));
    case "rrsets":
      if (extra !== undefined && third !== undefined && rest.length === 3) {
        return singleRrset(ctx, user, zone, extra, third);
      }
      return rrsets(ctx, zone);
    case "views":
      return views(ctx, user, zone, extra);
    case "batches":
      return batches(ctx, user, zone);
    case "history":
      return history(ctx, zone);
    case "restore":
      return withTag(restore(ctx, user, zone));
    case "dnssec":
      return dnssec(ctx, user, zone, extra);
    case "tsig-keys":
      return tsigKeys(ctx, user, zone, extra);
    case "query-log": {
      requireAdministrator(user);
      requireMatch(ctx, viewZone(user, zone), ownVersion);
      const { enabled, hours } = ctx.body as ZoneSwitchChange;
      zone.queryLog = { enabled, until: enabled ? until(hours) : null };
      zone.version = record(state, zone, byWeb(user), [changeOf("zone", "changed")]).id;
      audit(user, `zone.query_log.${enabled ? "enable" : "disable"}`, zone.name);
      return withTag(viewZone(user, zone));
    }
    case "ecs": {
      requireAdministrator(user);
      requireMatch(ctx, viewZone(user, zone), ownVersion);
      const { enabled } = ctx.body as ZoneEcsChange;
      zone.ecsEnabled = enabled;
      zone.version = record(state, zone, byWeb(user), [changeOf("zone", "changed")]).id;
      audit(user, `zone.ecs.${enabled ? "enable" : "disable"}`, zone.name);
      return withTag(viewZone(user, zone));
    }
    case "options": {
      requireAdministrator(user);
      requireMatch(ctx, viewZone(user, zone), ownVersion);
      const body = ctx.body as ZoneOptionsChange;
      if (body.disabled !== undefined) {
        zone.disabled = body.disabled;
      }
      if ("alias_of" in body) {
        const val = body.alias_of?.trim().replace(/\.$/, "") ?? "";
        zone.aliasOf = val === "" ? null : val;
      }
      if ("template" in body) {
        const val = body.template?.trim().replace(/\.$/, "") ?? "";
        zone.template = val === "" ? null : val;
      }
      if ("auto_ptr" in body) {
        const ap = body.auto_ptr;
        zone.autoPtr = ap?.enabled ? { ...ap } : null;
      }
      if ("confine_to_zone" in body) {
        zone.confineToZone = body.confine_to_zone ?? null;
      }
      if ("report_channel" in body) {
        const rc = body.report_channel ?? null;
        zone.reportChannel = rc === null ? null : rc.trim().replace(/\.$/, "");
      }
      if ("record_groups" in body) {
        if (zone.kind !== "primary" || zone.aliasOf !== null) {
          throw new Failure(
            "zone_read_only",
            "Record groups can only be attached to primary non-alias zones.",
          );
        }
        zone.recordGroups = validateRecordGroupList(body.record_groups);
      }
      zone.version = record(state, zone, byWeb(user), [changeOf("zone", "changed")]).id;
      audit(user, "zone.options", zone.name);
      return withTag(viewZone(user, zone));
    }
    case "import": {
      requireEditor(user, zone);
      const body = ctx.body as ImportZoneInput;
      const dryRun = ctx.query.get("dry_run") === "true";
      const lines = body.content
        .split("\n")
        .map((l) => l.trim())
        .filter((l) => l !== "" && !l.startsWith("$") && !l.startsWith(";"));
      const parsed: StoredChange[] = [];
      for (const line of lines) {
        const [recPart = "", commentPart = ""] = line.split(";", 2);
        const fields = recPart.trim().split(/\s+/);
        if (fields.length < 4) continue;
        const [ownerRaw = "@", ttlOrClass = "300", maybeClass = "IN", ...rest] = fields;
        const ttl = /^\d+$/.test(ttlOrClass) ? Number(ttlOrClass) : 300;
        const typeIdx = maybeClass.toUpperCase() === "IN" ? 0 : -1;
        const type = typeIdx === 0 ? (rest[0] ?? "") : maybeClass;
        const rdata = (typeIdx === 0 ? rest.slice(1) : rest).join(" ").trim();
        if (!type || !rdata) continue;
        const owner =
          ownerRaw === "@" || ownerRaw === `${zone.name}.`
            ? "@"
            : ownerRaw.replace(new RegExp(`\\.${zone.name}\\.?$`, "i"), "");
        const lowComment = commentPart.toLowerCase();
        const cIdx = lowComment.indexOf("comment:");
        const prefix = cIdx >= 0 ? lowComment.slice(0, cIdx) : lowComment;
        const disabled = prefix.includes("disabled");
        const comment = cIdx >= 0 ? commentPart.slice(cIdx + "comment:".length).trim() : "";
        const meta: StoredSetMeta = {
          ...(disabled ? { disabled: true } : {}),
          ...(comment !== "" ? { comment } : {}),
        };
        parsed.push({
          name: owner,
          type: type.toUpperCase(),
          value: { ttl, records: [rdata] },
          meta,
        });
      }
      const effective = parsed.filter((p) => {
        const cur = zone.sets.get(setKey(p.name, p.type));
        if (cur === undefined) return true;
        return !wasEqual(cur.value, p.value) || !wasEqual(cur.meta ?? {}, p.meta ?? {});
      });
      if (!dryRun && effective.length > 0) {
        applyBatch(state, zone, byWeb(user), effective);
        audit(user, "zone.import", zone.name);
      }
      const res: ImportZoneResult = {
        format: body.format === undefined || body.format === "auto" ? "bind" : body.format,
        imported: parsed.length,
        skipped: 0,
        dry_run: dryRun,
        warnings: [],
      };
      return res;
    }
    case "export": {
      const lines = [`$ORIGIN ${zone.name}.`, "$TTL 3600"];
      for (const s of zone.sets.values()) {
        const owner = s.name === "@" ? `${zone.name}.` : `${s.name}.${zone.name}.`;
        const parts: string[] = [];
        if (s.meta?.disabled) parts.push("disabled");
        if (s.meta?.comment) parts.push(`comment: ${s.meta.comment}`);
        const suffix = parts.length > 0 ? ` ; ${parts.join(" ")}` : "";
        for (const rec of s.value.records) {
          lines.push(`${owner}\t${String(s.value.ttl)}\tIN\t${s.type}\t${rec}${suffix}`);
        }
      }
      return new Answer(200, `${lines.join("\n")}\n`, {
        "Content-Type": "text/plain; charset=utf-8",
      });
    }
    case "clone": {
      requireAdministrator(user);
      const { target } = ctx.body as CloneZoneInput;
      const targetName = target.trim().toLowerCase().replace(/\.$/, "");
      const problem = nameError(targetName);
      if (problem !== undefined) throw invalid("target", problem);
      if (state.zones.has(targetName)) {
        throw new Failure("zone_exists", `The zone ${targetName} already exists.`, {
          errors: [finding("target", `The zone ${targetName} already exists.`)],
        });
      }
      const cloned = newZone(
        state,
        targetName,
        ["ns1.example.net."],
        "hostmaster.example.net.",
        byWeb(user),
      );
      const copyChanges: StoredChange[] = [];
      for (const s of zone.sets.values()) {
        if (s.name === "@" && (s.type === "SOA" || s.type === "NS")) continue;
        copyChanges.push({
          name: s.name,
          type: s.type,
          value: { ttl: s.value.ttl, records: [...s.value.records] },
          ...(s.meta !== undefined ? { meta: { ...s.meta } } : {}),
        });
      }
      if (copyChanges.length > 0) applyBatch(state, cloned, byWeb(user), copyChanges);
      audit(user, "zone.clone", `${zone.name}->${targetName}`);
      return withTag(viewZone(user, cloned), 201);
    }
    case "transfer": {
      requireAdministrator(user);
      requireMatch(ctx, viewZone(user, zone), ownVersion);
      const { transfer } = ctx.body as ZoneTransferChange;
      validateTransferConfig(zone.kind, transfer);
      validateTransferTsigKeys(zone, transfer);
      const ownerCatalog = zone.transfer?.owner_catalog;
      const catalogUid = zone.transfer?.catalog_uid;
      let next: ZoneTransferConfig | null = transfer === null ? null : structuredClone(transfer);
      if (ownerCatalog !== undefined || catalogUid !== undefined) {
        next = {
          ...(next ?? {}),
          ...(ownerCatalog !== undefined ? { owner_catalog: ownerCatalog } : {}),
          ...(catalogUid !== undefined ? { catalog_uid: catalogUid } : {}),
        };
      }
      zone.transfer = next;
      if (next?.zonemd_validation !== undefined) {
        zone.zonemdStatus = next.zonemd_validation;
      }
      zone.version = record(state, zone, byWeb(user), [changeOf("zone", "changed")]).id;
      audit(user, "zone.transfer", zone.name);
      return withTag(viewZone(user, zone));
    }
    case "transfer-status":
      return new Answer(200, viewTransferStatus(zone), { ETag: `"${zone.version}"` });
    case "resync": {
      requireAdministrator(user);
      if (zone.kind !== "secondary" && zone.kind !== "secondary_catalog") {
        throw new Failure(
          "invalid_request",
          "Only secondary and secondary_catalog zones can be resynchronized.",
          {
            errors: [
              finding(null, "Only secondary and secondary_catalog zones can be resynchronized."),
            ],
          },
        );
      }
      if (zone.disabled) {
        throw new Failure("invalid_request", "Disabled zones cannot be resynchronized.", {
          errors: [finding(null, "Disabled zones cannot be resynchronized.")],
        });
      }
      const now = isoAt(0);
      zone.transferState = "active";
      zone.lastAttempt = now;
      zone.lastRefresh = now;
      zone.nextRefresh = isoAt(hour);
      zone.expireAt = isoAt(7 * day);
      zone.lastError = "";
      zone.zonemdStatus = zone.transfer?.zonemd_validation ?? "disabled";
      zone.updated_at = now;
      audit(user, "zone.resync", zone.name);
      return new Answer(200, viewTransferStatus(zone), { ETag: `"${zone.version}"` });
    }
    case "notify": {
      if (roleIn(user, zone.name) === "viewer") {
        throw new Failure("forbidden", "Your role in this zone does not allow this.");
      }
      if (zone.kind === "secondary" || zone.kind === "secondary_catalog") {
        throw new Failure(
          "zone_read_only",
          "Manual NOTIFY applies only to primary and catalog zones.",
        );
      }
      if (zone.disabled) {
        return {
          zone: zone.name,
          sent: 0,
          notify_failed: zone.notifyFailed,
          error: `zone ${zone.name}. is disabled`,
        } satisfies NotifyResult;
      }
      const targets = zone.transfer?.also_notify?.length ?? 0;
      audit(user, "zone.notify", zone.name, `sent=${String(targets)}`);
      return {
        zone: zone.name,
        sent: targets,
        notify_failed: zone.notifyFailed,
      } satisfies NotifyResult;
    }
    case "catalog-members": {
      if (zone.kind !== "catalog") {
        throw new Failure("invalid_request", "Zone is not a catalog producer.", {
          errors: [finding(null, "Zone is not a catalog producer.")],
        });
      }
      if (ctx.method === "GET") {
        const res: CatalogMembers = {
          items:
            scenario.get().responses === "empty" ? [] : zone.catalogMembers.map((m) => ({ ...m })),
          coo: zone.catalogCoo,
        };
        return new Answer(200, res, { ETag: `"${zone.version}"` });
      }
      if (roleIn(user, zone.name) === "viewer") {
        throw new Failure("forbidden", "Your role in this zone does not allow this.");
      }
      requireMatch(ctx, viewZone(user, zone), ownVersion);
      if (ctx.method === "DELETE") {
        const target = (extra ?? "").trim().toLowerCase().replace(/\.$/, "");
        const idx = zone.catalogMembers.findIndex((m) => m.zone.toLowerCase() === target);
        if (idx < 0) throw notFound();
        zone.catalogMembers = zone.catalogMembers.filter((_, i) => i !== idx);
        zone.version = record(state, zone, byWeb(user), [changeOf("zone", "changed")]).id;
        audit(user, "catalog.member.delete", zone.name, target);
        return nothing;
      }
      const body = ctx.body as NewCatalogMember;
      const memberZone = body.zone.trim().toLowerCase().replace(/\.$/, "");
      const badName = nameError(memberZone);
      if (badName !== undefined) throw invalid("zone", badName);
      const group = (body.group ?? "").trim();
      const uid = (body.unique_id ?? "").trim();
      if ("coo" in body) {
        const cooRaw = (body.coo ?? "").trim();
        if (cooRaw === "") {
          zone.catalogCoo = "";
        } else {
          const cooClean = cooRaw.toLowerCase().replace(/\.$/, "");
          const badCoo = nameError(cooClean);
          if (badCoo !== undefined) throw invalid("coo", badCoo);
          zone.catalogCoo = cooClean;
        }
      }
      const existingIdx = zone.catalogMembers.findIndex((m) => m.zone.toLowerCase() === memberZone);
      if (existingIdx >= 0) {
        const prev = zone.catalogMembers[existingIdx];
        if (prev !== undefined) {
          zone.catalogMembers[existingIdx] = {
            unique_id: uid === "" ? prev.unique_id : uid,
            zone: memberZone,
            ...(group !== "" ? { group } : {}),
          };
        }
      } else {
        zone.catalogMembers.push({
          unique_id: uid === "" ? `m${fakeHex(`${zone.name}:${memberZone}`, 16)}` : uid,
          zone: memberZone,
          ...(group !== "" ? { group } : {}),
        });
      }
      zone.version = record(state, zone, byWeb(user), [changeOf("zone", "changed")]).id;
      audit(user, "catalog.member.add", zone.name, memberZone);
      const res: CatalogMembers = {
        items: zone.catalogMembers.map((m) => ({ ...m })),
        coo: zone.catalogCoo,
      };
      return new Answer(200, res, { ETag: `"${zone.version}"` });
    }
    default:
      throw new Failure("route_not_found", "The API has no such path.");
  }
}

function viewTransferStatus(zone: StoredZone): TransferStatus {
  return {
    zone: zone.name,
    kind: zone.kind,
    serial: Math.floor(Date.parse(zone.updated_at) / 1000),
    state: zone.transferState,
    last_refresh: zone.lastRefresh,
    last_attempt: zone.lastAttempt,
    next_refresh: zone.nextRefresh,
    expire_at: zone.expireAt,
    last_error: zone.lastError,
    zonemd_status: zone.zonemdStatus,
    notify_failed: zone.notifyFailed,
    ixfr_diffs: zone.ixfrDiffs,
    ixfr_oldest_serial: zone.ixfrOldestSerial,
    ixfr_newest_serial: zone.ixfrNewestSerial,
    transfer: zone.transfer === null ? null : structuredClone(zone.transfer),
  };
}

function csvCell(value: string): string {
  return /[",\n\r]/.test(value) ? `"${value.replaceAll('"', '""')}"` : value;
}

const allowedTransports = new Set(["udp", "tcp", "dot", "doh", "doh-h3", "doq"]);

function queryLogExport(ctx: Context, user: StoredUser): Answer {
  requireAdministrator(user);
  if (scenario.get().queryLogUnavailable) {
    throw new Failure(
      "log_unavailable",
      "The queries are not logged to a file of this server, so the API cannot read them.",
    );
  }
  const format = ctx.query.get("format") ?? "ndjson";
  if (format !== "ndjson" && format !== "csv") {
    throw new Failure("malformed_request", "format must be ndjson or csv.");
  }
  let zoneFilter = "";
  const rawZone = ctx.query.get("zone");
  if (rawZone !== null) {
    const cleaned = rawZone.trim().toLowerCase().replace(/\.$/, "");
    if (cleaned === "" || nameError(cleaned) !== undefined) {
      throw new Failure("malformed_request", "zone must be a valid DNS name.");
    }
    zoneFilter = cleaned;
  }
  let nameFilter = "";
  const rawName = ctx.query.get("name");
  if (rawName !== null) {
    const cleaned = rawName.trim().toLowerCase().replace(/\.$/, "");
    if (cleaned === "" || nameError(cleaned) !== undefined) {
      throw new Failure("malformed_request", "name must be a valid DNS name.");
    }
    nameFilter = cleaned;
  }
  const rawType = ctx.query.get("type");
  if (rawType !== null && !/^[A-Za-z0-9-]{1,32}$/.test(rawType)) {
    throw new Failure("malformed_request", "type must be a valid DNS record type.");
  }
  const typeFilter = rawType?.toUpperCase() ?? "";
  const rawRcode = ctx.query.get("rcode");
  if (rawRcode !== null && !/^[A-Za-z0-9-]{1,32}$/.test(rawRcode)) {
    throw new Failure("malformed_request", "rcode must be a valid DNS response code.");
  }
  const rcodeFilter = rawRcode?.toUpperCase() ?? "";
  const transportFilter = ctx.query.get("transport") ?? "";
  if (transportFilter !== "" && !allowedTransports.has(transportFilter)) {
    throw new Failure("malformed_request", "transport is not recognized.");
  }
  const since = ctx.query.get("since");
  if (since !== null && !isInstant(since)) {
    throw new Failure("malformed_request", "since must be an RFC 3339 timestamp.");
  }
  const untilParam = ctx.query.get("until");
  if (untilParam !== null && !isInstant(untilParam)) {
    throw new Failure("malformed_request", "until must be an RFC 3339 timestamp.");
  }
  const rawLimit = ctx.query.get("limit");
  let limit = 1000;
  if (rawLimit !== null) {
    if (!/^\d+$/.test(rawLimit)) {
      throw new Failure("malformed_request", "limit must be an integer from 1 to 1000.");
    }
    limit = Number(rawLimit);
    if (limit < 1 || limit > 1000) {
      throw new Failure("malformed_request", "limit must be an integer from 1 to 1000.");
    }
  }
  const sinceMs = since === null ? null : Date.parse(since);
  const untilMs = untilParam === null ? null : Date.parse(untilParam);
  const items = (scenario.get().responses === "empty" ? [] : state.queries)
    .filter((e) => zoneFilter === "" || e.zone === zoneFilter)
    .filter((e) => nameFilter === "" || e.name.toLowerCase() === nameFilter)
    .filter((e) => typeFilter === "" || e.type.toUpperCase() === typeFilter)
    .filter((e) => rcodeFilter === "" || e.rcode.toUpperCase() === rcodeFilter)
    .filter((e) => transportFilter === "" || e.transport === transportFilter)
    .filter((e) => sinceMs === null || Date.parse(e.time) >= sinceMs)
    .filter((e) => untilMs === null || Date.parse(e.time) <= untilMs)
    .slice(0, limit);

  if (format === "csv") {
    const header =
      "time,server,client,port,transport,zone,name,type,rcode,size,duration_us,view,ecs";
    const rows = items.map((e) =>
      [
        e.time,
        e.server,
        e.client,
        String(e.port),
        e.transport,
        e.zone ?? "",
        e.name,
        e.type,
        e.rcode,
        String(e.size),
        String(e.duration_us),
        e.view ?? "",
        e.ecs ?? "",
      ]
        .map(csvCell)
        .join(","),
    );
    return new Answer(200, `${[header, ...rows].join("\n")}\n`, {
      "Content-Type": "text/csv; charset=utf-8",
    });
  }
  const body = items.length === 0 ? "" : `${items.map((e) => JSON.stringify(e)).join("\n")}\n`;
  return new Answer(200, body, {
    "Content-Type": "application/x-ndjson; charset=utf-8",
  });
}

function queryLogEntries(ctx: Context, user: StoredUser) {
  requireAdministrator(user);
  if (scenario.get().queryLogUnavailable) {
    throw new Failure(
      "log_unavailable",
      "The queries are not logged to a file of this server, so the API cannot read them.",
    );
  }
  const rawZone = ctx.query.get("zone");
  let zoneFilter = "";
  if (rawZone !== null) {
    const cleaned = rawZone.trim().toLowerCase().replace(/\.$/, "");
    if (cleaned === "" || nameError(cleaned) !== undefined) {
      throw new Failure("malformed_request", "zone must be a valid DNS name.");
    }
    zoneFilter = cleaned;
  }
  const filtered =
    zoneFilter === "" ? state.queries : state.queries.filter((e) => e.zone === zoneFilter);
  return paginate(filtered, ctx);
}

function logPage<T extends { account: string | null }>(ctx: Context, user: StoredUser, all: T[]) {
  requireAdministrator(user);
  const name = (ctx.query.get("account") ?? "").trim().toLowerCase();
  return paginate(name === "" ? all : all.filter((e) => e.account === name), ctx);
}

function groupLinks(
  groupName: string,
): { zone: StoredZone; view: StoredView | null; position: number }[] {
  const out: { zone: StoredZone; view: StoredView | null; position: number }[] = [];
  for (const zone of state.zones.values()) {
    const pos = zone.recordGroups.indexOf(groupName);
    if (pos >= 0) out.push({ zone, view: null, position: pos });
    for (const view of zone.views.values()) {
      const vpos = view.recordGroups.indexOf(groupName);
      if (vpos >= 0) out.push({ zone, view, position: vpos });
    }
  }
  out.sort((a, b) => {
    const zc = a.zone.name.localeCompare(b.zone.name, "en", { numeric: true });
    if (zc !== 0) return zc;
    const av = a.view?.name ?? "";
    const bv = b.view?.name ?? "";
    return av < bv ? -1 : av > bv ? 1 : 0;
  });
  return out;
}

function viewRecordGroup(g: StoredRecordGroup): RecordGroup {
  const inactive = [...g.sets.values()].filter((s) => !viewGroupSetIn(g.sets, s).active).length;
  return {
    name: g.name,
    description: g.description,
    disabled: g.disabled,
    allow_apex_ns: g.allowApexNS,
    rrset_count: g.sets.size,
    inactive_rrset_count: inactive,
    zone_count: groupLinks(g.name).length,
    created_at: g.created_at,
    updated_at: g.updated_at,
    content_version: g.content,
    version: g.version,
  };
}

function groupRRsetIn(g: StoredRecordGroup, name: string, type: string): GroupRRset | null {
  const set = g.sets.get(setKey(name, type));
  return set === undefined ? null : viewGroupSetIn(g.sets, set);
}

function validateGroupDescriptionText(description: string): void {
  if (description.length > 500 || /[\p{Cc}]/u.test(description)) {
    throw invalid("description", "Must be valid UTF-8 up to 500 bytes without control characters.");
  }
}

function validateGroupPutMeta(c: Extract<GroupChange, { op: "put" }>, index: number | null): void {
  const at = (field: string, detail: string) =>
    new Failure("invalid_request", detail, {
      errors: [{ index, field, name: c.name, type: c.type, detail }],
    });
  if (c.expires_at !== undefined && c.expires_at !== null) {
    if (
      c.expires_at.length > 40 ||
      !c.expires_at.endsWith("Z") ||
      !isInstant(c.expires_at) ||
      /^0001-01-01T00:00:00(\.0+)?Z$/.test(c.expires_at)
    ) {
      throw at("expires_at", "Must be an instant in UTC, such as 2026-01-31T12:00:00Z, or null.");
    }
  }
  if (c.weights && c.weights.length > 0) {
    if (c.type !== "A" && c.type !== "AAAA") {
      throw at("weights", "Weighted round robin supports only A and AAAA.");
    }
    if (c.weights.length !== c.records.length) {
      throw at("weights", "Weights count must match records count.");
    }
    if (c.weights.some((w) => !Number.isInteger(w) || w < 1 || w > 4294967295)) {
      throw at("weights", "Candidate weight must be greater than zero.");
    }
  }
}

function computeGroupImpact(
  user: StoredUser,
  group: StoredRecordGroup,
  simulatedSets: Map<string, StoredGroupSet>,
): { count: number; visible: GroupZoneImpact[] } {
  const links = groupLinks(group.name);
  const visible: GroupZoneImpact[] = [];
  for (const link of links) {
    if (roleIn(user, link.zone.name) === undefined) continue;
    const composed = composeTarget(link.zone, link.view ?? undefined, {
      name: group.name,
      sets: simulatedSets,
    });
    visible.push({
      zone: link.zone.name,
      view: link.view?.name ?? null,
      warnings: composed.warnings,
      problems: [],
    });
  }
  return { count: links.length, visible };
}

function applyGroupChanges(
  ctx: Context,
  user: StoredUser,
  group: StoredRecordGroup,
  changes: GroupChange[],
  singleSet = false,
): GroupEditResult {
  const wanted: StoredGroupChange[] = changes.map((c) => {
    if (c.op === "delete") return { name: c.name, type: c.type, value: null };
    const existing = group.sets.get(setKey(c.name, c.type));
    const prev = existing?.meta ?? {};
    const nextMeta: StoredSetMeta = { ...prev };
    if (c.disabled !== undefined) nextMeta.disabled = c.disabled;
    if (c.comment === null || c.comment === "") delete nextMeta.comment;
    else if (c.comment !== undefined) nextMeta.comment = c.comment;
    if (c.expires_at === null) delete nextMeta.expires_at;
    else if (c.expires_at !== undefined) nextMeta.expires_at = c.expires_at;
    if (c.auto_hints !== undefined) nextMeta.auto_hints = c.auto_hints;
    const explicitWeights =
      c.weights !== undefined && c.weights !== null && c.weights.length > 0 ? c.weights : undefined;
    const canonical = canonicalizeIPChange(c.type, c.records, explicitWeights);
    if (c.weights === null || c.weights?.length === 0) {
      delete nextMeta.weights;
    } else if (canonical.weights !== undefined) {
      nextMeta.weights = canonical.weights;
    } else if (
      nextMeta.weights !== undefined &&
      nextMeta.weights.length !== canonical.records.length
    ) {
      delete nextMeta.weights;
    }
    return {
      name: c.name,
      type: c.type,
      value: { ttl: c.ttl ?? 3600, records: canonical.records },
      merge: c.merge ?? existing?.merge ?? false,
      meta: nextMeta,
    };
  });

  const effectiveChanges: GroupHistoryChange[] = [];
  const effectiveWanted: StoredGroupChange[] = [];
  for (const w of wanted) {
    const existing = group.sets.get(setKey(w.name, w.type));
    const before = existing?.value ?? null;
    const prevMeta = existing?.meta ?? {};
    const prevMerge = existing?.merge ?? false;
    const changed =
      !wasEqual(before, w.value) ||
      (w.value !== null && (prevMerge !== (w.merge ?? false) || !wasEqual(prevMeta, w.meta ?? {})));
    if (changed) {
      effectiveChanges.push(groupChangeOfSet(w.name, w.type, before, w.value));
      effectiveWanted.push(w);
    }
  }

  const checked = checkGroupChanges(group, changes);
  const problems = singleSet
    ? checked.problems.map((p) => ({ ...p, index: null }))
    : checked.problems;

  // Build simulated set collection for impact calculation.
  const simulated = new Map(group.sets);
  const now = isoAt(0);
  for (const w of effectiveWanted) {
    if (w.value === null) simulated.delete(setKey(w.name, w.type));
    else {
      simulated.set(setKey(w.name, w.type), {
        name: w.name,
        type: w.type,
        value: w.value,
        merge: w.merge ?? false,
        ...(w.meta !== undefined ? { meta: w.meta } : {}),
        order: state.order + 1,
        version: group.content,
        updated_at: now,
        updated_by: user.username,
      });
    }
  }
  const impact = computeGroupImpact(user, group, simulated);

  if (ctx.query.get("dry_run") === "true") {
    return {
      batch: null,
      changes: effectiveChanges,
      problems,
      warnings: [],
      impacted_zones_count: impact.count,
      impacted_zones: impact.visible,
      content_version: group.content,
    };
  }
  if (problems.length > 0) {
    throw new Failure(
      checked.code ?? "invalid_request",
      problems[0]?.detail ?? "Invalid record group change.",
      { errors: problems },
    );
  }
  if (effectiveWanted.length === 0) {
    return {
      batch: null,
      changes: [],
      problems: [],
      warnings: [],
      impacted_zones_count: impact.count,
      impacted_zones: impact.visible,
      content_version: group.content,
    };
  }
  const batch = applyGroupBatchState(state, group, byWeb(user), effectiveWanted);
  audit(user, "record_group.batch", group.name, `changes=${String(effectiveWanted.length)}`);
  return {
    batch: batch.id,
    changes: effectiveChanges,
    problems: [],
    warnings: [],
    impacted_zones_count: impact.count,
    impacted_zones: impact.visible,
    content_version: group.content,
  };
}

function interfereGroup(user: StoredUser, group: StoredRecordGroup, changes: GroupChange[]): void {
  const author = user.username === "admin" ? "editor" : "admin";
  const info: BatchInfo = { time: isoAt(0), author, origin: "api", server: "ns2" };
  applyGroupBatchState(
    state,
    group,
    info,
    changes.map((change) => {
      const existing = group.sets.get(setKey(change.name, change.type));
      const ttl = existing?.value.ttl === 900 ? 600 : 900;
      const own = change.op === "put" ? change.records : [];
      return {
        name: change.name,
        type: change.type,
        value: { ttl, records: existing?.value.records ?? own },
        merge: existing?.merge ?? false,
      };
    }),
  );
}

function recordGroupRoutes(
  ctx: Context,
  user: StoredUser,
  name: string | undefined,
  rest: string[],
) {
  if (name === undefined) {
    if (ctx.method === "GET") {
      requireRecordGroupReader(user);
      const search = (ctx.query.get("search") ?? "").trim().toLowerCase();
      const visible = [...state.recordGroups.values()]
        .filter(
          (g) =>
            search === "" ||
            g.name.toLowerCase().includes(search) ||
            g.description.toLowerCase().includes(search),
        )
        .sort((a, b) => a.name.localeCompare(b.name, "en", { numeric: true }));
      const page = paginate(visible, ctx);
      return { ...page, items: page.items.map(viewRecordGroup) };
    }
    if (ctx.method === "POST") {
      requireAdministrator(user);
      const body = ctx.body as RecordGroupCreateRequest;
      const cleanName = body.name.trim();
      if (!validGroupName.test(cleanName)) {
        throw invalid(
          "name",
          "Must start with a lowercase letter or digit and contain only lowercase letters, digits, hyphens and underscores.",
        );
      }
      const desc = body.description ?? "";
      validateGroupDescriptionText(desc);
      if (state.recordGroups.has(cleanName)) {
        const detail = "A record group with this name already exists.";
        throw new Failure("name_in_use", detail, { errors: [finding("name", detail)] });
      }
      const now = isoAt(0);
      const ver = nextVersion(state);
      const createdGroup: StoredRecordGroup = {
        name: cleanName,
        description: desc,
        disabled: body.disabled ?? false,
        allowApexNS: body.allow_apex_ns ?? false,
        created_at: now,
        updated_at: now,
        version: ver,
        content: ver,
        sets: new Map(),
        history: [
          {
            id: ver,
            time: now,
            author: user.username,
            origin: "web",
            server: "ns1",
            changes: [groupChangeOf("created")],
          },
        ],
      };
      state.recordGroups.set(cleanName, createdGroup);
      audit(
        user,
        "record_group.create",
        cleanName,
        `disabled=${String(createdGroup.disabled)} allow_apex_ns=${String(createdGroup.allowApexNS)}`,
      );
      return withTag(viewRecordGroup(createdGroup), 201);
    }
    throw new Failure("method_not_allowed", "Method not allowed.");
  }

  const [section, extra, third] = rest;
  // Require reader permission before disclosing group existence for reads; admin/editor for writes.
  if (section === "detach") {
    if (!hasAnyZoneEditor(user)) {
      throw new Failure("forbidden", "You do not have editor access to any zone.");
    }
  } else {
    requireRecordGroupReader(user);
  }
  if (!validGroupName.test(name)) throw notFound();
  const group = state.recordGroups.get(name);
  if (group === undefined) throw notFound();

  switch (section) {
    case undefined: {
      if (ctx.method === "GET") return withTag(viewRecordGroup(group));
      requireAdministrator(user);
      requireMatch(ctx, viewRecordGroup(group), ownVersion);
      if (ctx.method === "PUT") {
        const body = ctx.body as RecordGroupUpdateRequest;
        if (
          body.description === undefined &&
          body.disabled === undefined &&
          body.allow_apex_ns === undefined
        ) {
          throw invalid(
            "description",
            "At least one field (description, disabled, or allow_apex_ns) must be provided.",
          );
        }
        if (body.description !== undefined) {
          validateGroupDescriptionText(body.description);
          group.description = body.description;
        }
        if (body.disabled !== undefined) group.disabled = body.disabled;
        if (body.allow_apex_ns !== undefined) group.allowApexNS = body.allow_apex_ns;
        const batch = recordGroupHistory(state, group, byWeb(user), [groupChangeOf("changed")]);
        group.version = batch.id;
        audit(user, "record_group.update", group.name);
        return withTag(viewRecordGroup(group));
      }
      if (ctx.method === "DELETE") {
        const force = ctx.query.get("force") === "true";
        const links = groupLinks(group.name);
        if (links.length > 0 && !force) {
          const visible = links
            .filter((l) => roleIn(user, l.zone.name) !== undefined)
            .map((l) => ({ zone: l.zone.name, view: l.view?.name ?? null }));
          throw new Failure(
            "group_in_use",
            `The record group is still attached to ${String(links.length)} ${links.length === 1 ? "zone or view" : "zones or views"}.`,
            { zone_count: links.length, zones: visible },
          );
        }
        if (force) {
          for (const link of links) {
            if (link.view !== null) {
              link.view.recordGroups = link.view.recordGroups.filter((g) => g !== group.name);
              link.view.version = nextVersion(state);
            } else {
              link.zone.recordGroups = link.zone.recordGroups.filter((g) => g !== group.name);
              link.zone.version = nextVersion(state);
            }
          }
        }
        state.recordGroups.delete(group.name);
        audit(user, "record_group.delete", group.name, `force=${String(force)}`);
        return nothing;
      }
      throw new Failure("method_not_allowed", "Method not allowed.");
    }
    case "rrsets": {
      if (extra !== undefined && third !== undefined && rest.length === 3) {
        requireAdministrator(user);
        const setName = extra.toLowerCase();
        const setType = canonicalType(third);
        const current = groupRRsetIn(group, setName, setType);
        if (ctx.method === "DELETE") {
          if (current === null) throw notFound();
          requireMatch(ctx, current, ownVersion);
          applyGroupChanges(
            ctx,
            user,
            group,
            [{ op: "delete", name: setName, type: setType, version: current.version }],
            true,
          );
          return nothing;
        }
        if (ctx.method === "PUT") {
          requireMatch(ctx, current, ownVersion);
          const body = ctx.body as GroupRRsetPutRequest;
          const change: Extract<GroupChange, { op: "put" }> = {
            op: "put",
            name: setName,
            type: setType,
            version: current?.version ?? null,
            records: body.records,
            ...(body.ttl !== undefined ? { ttl: body.ttl } : {}),
            ...(body.merge !== undefined ? { merge: body.merge } : {}),
            ...(body.disabled !== undefined ? { disabled: body.disabled } : {}),
            ...(body.comment !== undefined ? { comment: body.comment } : {}),
            ...(body.expires_at !== undefined ? { expires_at: body.expires_at } : {}),
            ...(body.auto_hints !== undefined ? { auto_hints: body.auto_hints } : {}),
            ...(body.weights !== undefined ? { weights: body.weights } : {}),
          };
          validateGroupPutMeta(change, null);
          return withTag(applyGroupChanges(ctx, user, group, [change], true));
        }
        throw new Failure("route_not_found", "The API has no such path.");
      }
      const search = (ctx.query.get("search") ?? "").trim().toLowerCase();
      const type = ctx.query.get("type") ?? "";
      const list = [...group.sets.values()]
        .filter((s) => type === "" || s.type === type)
        .filter(
          (s) =>
            search === "" ||
            s.name.toLowerCase().includes(search) ||
            s.value.records.some((r) => r.toLowerCase().includes(search)) ||
            (s.meta?.comment?.toLowerCase().includes(search) ?? false),
        )
        .sort((a, b) => compareNames(a.name, b.name) || order(a.type) - order(b.type))
        .map((s) => viewGroupSetIn(group.sets, s));
      return paginate(list, ctx);
    }
    case "batches": {
      requireAdministrator(user);
      const { changes } = ctx.body as GroupBatchRequest;
      if (changes.length < 1 || changes.length > 1000) {
        throw invalid("changes", "A batch has from 1 to 1000 changes.");
      }
      for (const [index, c] of changes.entries()) {
        if (c.op === "put") validateGroupPutMeta(c, index);
      }
      if (scenario.get().conflictNext && ctx.query.get("dry_run") !== "true") {
        scenario.set({ conflictNext: false });
        interfereGroup(user, group, changes);
      }
      const conflicts = changes.flatMap((change, index) => {
        const current = groupRRsetIn(group, change.name, change.type);
        if ((current?.version ?? null) === change.version) return [];
        return [{ index, name: change.name, type: change.type, current }];
      });
      if (conflicts.length > 0) {
        throw new Failure("version_conflict", "Some records changed after you read them.", {
          conflicts,
        });
      }
      return applyGroupChanges(ctx, user, group, changes);
    }
    case "zones": {
      const visible: GroupZoneLink[] = groupLinks(group.name)
        .filter((l) => roleIn(user, l.zone.name) !== undefined)
        .map((l) => ({
          zone: l.zone.name,
          view: l.view?.name ?? null,
          position: l.position,
        }));
      return paginate(visible, ctx);
    }
    case "attach": {
      if (!hasAnyZoneEditor(user)) {
        throw new Failure("forbidden", "You do not have editor access to any zone.");
      }
      const body = ctx.body as GroupAttachRequest;
      if (body.targets.length === 0) {
        throw invalid("targets", "Provide at least one target zone or view.");
      }
      if (
        body.position !== undefined &&
        body.position !== null &&
        (!Number.isInteger(body.position) ||
          body.position < 0 ||
          body.position >= maxGroupsPerTarget)
      ) {
        throw invalid(
          "position",
          `Must be a whole number from 0 to ${String(maxGroupsPerTarget - 1)}.`,
        );
      }
      // Validate all targets before mutating any (atomic).
      const resolvedTargets: { zone: StoredZone; view: StoredView | null }[] = [];
      for (const t of body.targets) {
        const zoneName = t.zone.trim().toLowerCase().replace(/\.$/, "");
        const zone = visibleZone(user, zoneName);
        requireEditor(user, zone);
        if (zone.kind !== "primary" || zone.aliasOf !== null) {
          throw new Failure(
            "zone_read_only",
            "Record groups can only be attached to primary non-alias zones.",
          );
        }
        let view: StoredView | null = null;
        if (t.view !== undefined && t.view !== null && t.view !== "") {
          view = zone.views.get(t.view) ?? null;
          if (view === null) throw notFound();
        }
        const list = view !== null ? view.recordGroups : zone.recordGroups;
        if (list.includes(group.name)) {
          const detail = `Record group "${group.name}" is already attached to ${zone.name}${view ? ` (${view.name})` : ""}.`;
          throw new Failure("duplicate_record_group", detail, {
            errors: [finding("record_groups", detail)],
          });
        }
        if (list.length >= maxGroupsPerTarget) {
          const detail = `At most ${String(maxGroupsPerTarget)} record groups can be attached.`;
          throw new Failure("too_many_record_groups", detail, {
            errors: [finding("record_groups", detail)],
          });
        }
        resolvedTargets.push({ zone, view });
      }
      const batchId = nextVersion(state);
      const outcomes: GroupTargetOutcome[] = [];
      for (const { zone, view } of resolvedTargets) {
        const list = view !== null ? [...view.recordGroups] : [...zone.recordGroups];
        const pos =
          body.position !== undefined && body.position !== null
            ? Math.min(body.position, list.length)
            : list.length;
        list.splice(pos, 0, group.name);
        if (view !== null) {
          view.recordGroups = list;
          view.version = nextVersion(state);
        } else {
          zone.recordGroups = list;
          zone.version = record(state, zone, byWeb(user), [changeOf("zone", "changed")]).id;
        }
        outcomes.push({
          zone: zone.name,
          view: view?.name ?? null,
          record_groups: list,
        });
      }
      audit(user, "record_group.attach", group.name, `targets=${String(outcomes.length)}`);
      return {
        group: group.name,
        batch: batchId,
        targets: outcomes,
      } satisfies GroupLinkResult;
    }
    case "detach": {
      const body = ctx.body as GroupDetachRequest;
      if (body.targets.length === 0) {
        throw invalid("targets", "Provide at least one target zone or view.");
      }
      const materialize = Boolean(body.materialize);
      const resolvedTargets: { zone: StoredZone; view: StoredView | null }[] = [];
      for (const t of body.targets) {
        const zoneName = t.zone.trim().toLowerCase().replace(/\.$/, "");
        const zone = visibleZone(user, zoneName);
        requireEditor(user, zone);
        let view: StoredView | null = null;
        if (t.view !== undefined && t.view !== null && t.view !== "") {
          view = zone.views.get(t.view) ?? null;
          if (view === null) throw notFound();
        }
        resolvedTargets.push({ zone, view });
      }
      const batchId = nextVersion(state);
      const outcomes: GroupTargetOutcome[] = [];
      for (const { zone, view } of resolvedTargets) {
        if (materialize) {
          const composed = composeTarget(zone, view ?? undefined);
          const targetSets = view !== null ? view.sets : zone.sets;
          const matChanges: StoredChange[] = [];
          for (const entry of composed.entries) {
            if (entry.overridden) continue;
            if (entry.origin === "group" && entry.source_group === group.name) {
              matChanges.push({
                name: entry.name,
                type: entry.type,
                value: { ttl: entry.ttl, records: [...entry.records] },
                meta: {
                  ...(entry.comment ? { comment: entry.comment } : {}),
                  ...(entry.expires_at ? { expires_at: entry.expires_at } : {}),
                  ...(entry.auto_hints ? { auto_hints: true } : {}),
                  ...(entry.weights ? { weights: [...entry.weights] } : {}),
                },
              });
            } else if (
              entry.origin === "direct" &&
              (entry.merged_from?.includes(group.name) ?? false)
            ) {
              const existing = targetSets.get(setKey(entry.name, entry.type));
              if (existing !== undefined) {
                matChanges.push({
                  name: entry.name,
                  type: entry.type,
                  value: { ttl: entry.ttl, records: [...entry.records] },
                  ...(existing.meta !== undefined ? { meta: { ...existing.meta } } : {}),
                });
              }
            }
          }
          if (matChanges.length > 0) {
            applyBatch(state, zone, byWeb(user), matChanges, targetSets);
          }
        }
        const list = (view !== null ? view.recordGroups : zone.recordGroups).filter(
          (g) => g !== group.name,
        );
        if (view !== null) {
          view.recordGroups = list;
          view.version = nextVersion(state);
        } else {
          zone.recordGroups = list;
          zone.version = record(state, zone, byWeb(user), [changeOf("zone", "changed")]).id;
        }
        outcomes.push({
          zone: zone.name,
          view: view?.name ?? null,
          record_groups: list,
        });
      }
      audit(
        user,
        "record_group.detach",
        group.name,
        `targets=${String(outcomes.length)} materialize=${String(materialize)}`,
      );
      return {
        group: group.name,
        batch: batchId,
        materialized: materialize,
        targets: outcomes,
      } satisfies GroupLinkResult;
    }
    case "history": {
      const nameFilter = ctx.query.get("name")?.trim().toLowerCase();
      const typeFilter = ctx.query.get("type");
      const items = group.history.flatMap((batch) => {
        const changes = batch.changes.filter(
          (c) =>
            (nameFilter === undefined || c.name === nameFilter) &&
            (typeFilter === null || c.type === typeFilter),
        );
        return changes.length === 0 ? [] : [{ ...batch, changes }];
      });
      return paginate(items, ctx);
    }
    case "restore": {
      requireAdministrator(user);
      const body = ctx.body as RestoreTarget;
      const dryRun = ctx.query.get("dry_run") === "true";
      if (!dryRun) {
        requireMatch(ctx, viewRecordGroup(group), (g) => g.content_version);
      }
      const pos = group.history.findIndex((b) => b.id === body.batch);
      const batch = group.history[pos];
      if (batch === undefined) throw notFound();
      const wanted = new Map<string, StoredGroupChange>();
      const want = (c: GroupHistoryChange, value: StoredGroupChange["value"]) => {
        if (c.name !== null && c.type !== null) {
          wanted.set(setKey(c.name, c.type), { name: c.name, type: c.type, value });
        }
      };
      if (body.scope === "instant") {
        for (const later of group.history.slice(0, pos)) {
          for (const c of later.changes.filter((item) => item.applied)) want(c, c.before);
        }
      } else {
        for (const c of batch.changes) {
          if (body.scope === "rrset" && (c.name !== body.name || c.type !== body.type)) continue;
          want(c, body.value === "after" ? c.after : c.before);
        }
        if (wanted.size === 0) throw notFound();
      }
      const asChanges: GroupChange[] = [...wanted.values()].map((w) =>
        w.value === null
          ? { op: "delete", name: w.name, type: w.type, version: "" }
          : { op: "put", name: w.name, type: w.type, version: null, ...w.value },
      );
      return withTag(applyGroupChanges(ctx, user, group, asChanges));
    }
    default:
      throw new Failure("route_not_found", "The API has no such path.");
  }
}

function route(ctx: Context): unknown {
  const [first, second, ...rest] = ctx.path;
  if (ctx.method !== "GET" && !ctx.fromInterface) {
    throw new Failure("forged_request", "This request did not come from the interface.");
  }
  if (first === "session") return session(ctx);
  const user = currentUser();
  checkAccount(ctx, user);
  if (first === "me") return me(ctx, user);
  if (user.must_change_password) {
    throw new Failure("password_change_required", "Change your password first.");
  }
  if (first === "status") return status(user);
  const { responses } = scenario.get();
  if (responses === "failing") {
    throw new Failure("storage_unavailable", "The server could not read its database.");
  }
  switch (first) {
    case "zones":
      return second === undefined ? zones(ctx, user) : zoneRoutes(ctx, user, second, rest);
    case "record-groups":
      return recordGroupRoutes(ctx, user, second, rest);
    case "tokens":
      return tokens(ctx, user, second);
    case "users":
      return users(ctx, user, ctx.path.slice(1));
    case "servers":
      return servers(ctx, user, second);
    case "debug":
      return serverSwitch(ctx, user, "debug");
    case "query-log":
      if (second === "entries" && rest.length === 0 && ctx.method === "GET") {
        return queryLogEntries(ctx, user);
      }
      if (second === "export" && rest.length === 0 && ctx.method === "GET") {
        return queryLogExport(ctx, user);
      }
      if (second === undefined) return serverSwitch(ctx, user, "queryLog");
      throw new Failure("route_not_found", "The API has no such path.");
    case "audit":
      return logPage(ctx, user, state.audit);
    case "access-log":
      return logPage(ctx, user, state.access);
    default:
      throw new Failure("route_not_found", "The API has no such path.");
  }
}

function answer(path: string, init: RequestInit): Response {
  const url = new URL(path, "http://simulated.invalid");
  const body = typeof init.body === "string" ? (JSON.parse(init.body) as unknown) : undefined;
  const headers = new Headers(init.headers);
  const ctx: Context = {
    method: init.method ?? "GET",
    path: url.pathname.split("/").slice(3).map(decodeURIComponent),
    query: url.searchParams,
    body,
    ifMatch: headers.get("If-Match"),
    ifNone: headers.get("If-None-Match") === "*",
    fromInterface: headers.has("X-UDNS-Request"),
    expectedAccount: headers.get("X-UDNS-Account"),
  };
  try {
    const result = route(ctx);
    const {
      status: code,
      body: content,
      headers: more,
    } = result instanceof Answer ? result : new Answer(200, result);
    if (content === undefined) return new Response(null, { status: code, headers: more });
    if (
      typeof content === "string" &&
      (more["Content-Type"]?.startsWith("text/") ||
        more["Content-Type"]?.startsWith("application/x-ndjson"))
    ) {
      return new Response(content, { status: code, headers: more });
    }
    return Response.json(content, { status: code, headers: more });
  } catch (error) {
    if (!(error instanceof Failure)) throw error;
    const { problem } = error;
    return new Response(JSON.stringify(problem), {
      status: problem.status,
      headers: {
        "Content-Type": "application/problem+json",
        ...(problem.status === 401 ? { "WWW-Authenticate": "Bearer" } : {}),
        ...([429, 503].includes(problem.status) ? { "Retry-After": String(error.wait) } : {}),
      },
    });
  }
}

/** Neither a reading, nor a session, nor the plan of a restoration. */
function isChange(path: string, { method = "GET" }: RequestInit): boolean {
  const url = new URL(path, "http://simulated.invalid");
  return (
    method !== "GET" &&
    !url.pathname.endsWith("/session") &&
    url.searchParams.get("dry_run") !== "true"
  );
}

export const simulatedTransport: Transport = async (path, init) => {
  const delay = scenario.get().responses === "slow" ? 4000 : latency;
  if (delay > 0) {
    await new Promise((resolve) => setTimeout(resolve, delay));
  }
  init.signal?.throwIfAborted();
  const response = answer(path, init);
  if (response.ok && scenario.get().loseNext && isChange(path, init)) {
    scenario.set({ loseNext: false });
    // What `fetch` says when the connection falls.
    throw new TypeError("Failed to fetch");
  }
  return response;
};
