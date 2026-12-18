import { statusOf, type ProblemCode } from "../api/problem";
import type { Transport } from "../api/transport";
import type {
  Account,
  Change,
  CreatedToken,
  CreatedTsigKey,
  CreatedZones,
  Credentials,
  DnssecAction,
  DnssecOptions,
  Dnssec,
  EditResult,
  Finding,
  HistoryChange,
  NewBatch,
  NewToken,
  NewTsigKey,
  NewUser,
  NewZones,
  Origin,
  Page,
  PasswordChange,
  PermissionInput,
  Problem,
  RestoreTarget,
  Role,
  ServerSwitch,
  ServerSwitchChange,
  Status,
  Switch,
  User,
  UserChange,
  Zone,
  ZoneSwitchChange,
} from "./shapes";
import { contactError, contactName } from "../dns/mailbox";
import { absolute, compareNames, nameError, relative } from "../dns/names";
import { checkZone, passwordProblem } from "./rules";
import { scenario } from "./scenario";
import {
  applyBatch,
  changeOf,
  changeOfSet,
  createState,
  fakeHex,
  isoAt,
  newKey,
  newZone,
  nextVersion,
  record,
  setKey,
  viewSet,
  type BatchInfo,
  type State,
  type StoredChange,
  type StoredUser,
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

function roleIn(user: StoredUser, zone: string): Role | undefined {
  if (user.administrator) return "administrator";
  return user.permissions.find((p) => p.zone === zone)?.role;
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
  return {
    name: zone.name,
    role: roleIn(user, zone.name) ?? "viewer",
    rrset_count: zone.sets.size,
    inactive_rrset_count: [...zone.sets.values()].filter((s) => !viewSet(zone, s).active).length,
    serial: Math.floor(Date.parse(zone.updated_at) / 1000),
    updated_at: zone.updated_at,
    dnssec: zone.dnssec.state,
    query_log: zone.queryLog,
    stale_challenges: stale.map((s) => s.name),
    content_version: zone.content,
    version: zone.version,
  };
}

function viewRRset(zone: StoredZone, name: string, type: string) {
  const set = zone.sets.get(setKey(name, type));
  if (set === undefined) return null;
  const view = viewSet(zone, set);
  if (type !== "SOA") return view;
  // The serial is the time of the newest version of the zone (specs/007).
  const serial = String(Math.floor(Date.parse(zone.updated_at) / 1000));
  return {
    ...view,
    records: view.records.map((r) => r.split(" ").with(2, serial).join(" ")),
  };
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

/** Creates all the zones, or none. */
function createZones(body: NewZones, user: StoredUser): Zone[] {
  const names = body.names.map((name) => name.trim().toLowerCase().replace(/\.$/, ""));
  for (const [i, name] of names.entries()) {
    const problem = nameError(name);
    if (problem !== undefined) throw invalid("names", problem, i);
  }
  for (const [i, server] of body.nameservers.entries()) {
    const problem = nameError(server);
    if (problem !== undefined) throw invalid("nameservers", `${server}: ${problem}`, i);
  }
  const badContact = contactError(body.contact);
  if (badContact !== undefined) throw invalid("contact", badContact);
  // The API has the contact as it is in the SOA record: only people type an address.
  if (contactName(body.contact) !== body.contact) {
    throw invalid("contact", "Enter the contact as a name, such as hostmaster.example.net.");
  }
  const existing = names.flatMap((name, i) =>
    state.zones.has(name) ? [finding("names", `The zone ${name} already exists.`, i)] : [],
  );
  if (existing[0] !== undefined) {
    throw new Failure("zone_exists", existing[0].detail, { errors: existing });
  }
  return names.map((name) => {
    const zone = newZone(state, name, body.nameservers, body.contact, byWeb(user));
    audit(user, "zone.create", name);
    return viewZone(user, zone);
  });
}

/** Pretends that somebody else saved the same record sets a moment ago. */
function interfere(user: StoredUser, zone: StoredZone, changes: Change[]): void {
  const author = user.username === "admin" ? "editor" : "admin";
  const info: BatchInfo = { time: isoAt(0), author, origin: "api", server: "ns2" };
  applyBatch(
    state,
    zone,
    info,
    changes.map((change) => {
      const { name, type } = change;
      const value = zone.sets.get(setKey(name, type))?.value;
      const ttl = value?.ttl === 900 ? 600 : 900;
      const own = change.op === "put" ? change.records : [];
      return { name, type, value: { ttl, records: value?.records ?? own } };
    }),
  );
}

const wasEqual = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

/** What sets would become, without what would stay as it is. */
function changesOf(zone: StoredZone, wanted: Iterable<StoredChange>): HistoryChange[] {
  return [...wanted].flatMap(({ name, type, value }) => {
    const before = zone.sets.get(setKey(name, type))?.value ?? null;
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
    changes.map((c) => ({ name: c.name ?? "", type: c.type ?? "", value: c.after })),
  );
  return { batch: id, changes, problems, warnings: [], content_version: zone.content };
}

function batches(ctx: Context, user: StoredUser, zone: StoredZone): EditResult {
  requireEditor(user, zone);
  const { changes } = ctx.body as NewBatch;
  if (changes.length < 1 || changes.length > 1000) {
    throw invalid("changes", "A batch has from 1 to 1000 changes.");
  }
  if (scenario.get().conflictNext && ctx.query.get("dry_run") !== "true") {
    scenario.set({ conflictNext: false });
    interfere(user, zone, changes);
  }
  const conflicts = changes.flatMap((change, index) => {
    const current = viewRRset(zone, change.name, change.type);
    if ((current?.version ?? null) === change.version) return [];
    return [{ index, name: change.name, type: change.type, current }];
  });
  if (conflicts.length > 0) {
    throw new Failure("version_conflict", "Some records changed after you read them.", {
      conflicts,
    });
  }
  const wanted = changes.map((c) => ({
    name: c.name,
    type: c.type,
    value: c.op === "delete" ? null : { ttl: c.ttl ?? 3600, records: c.records },
  }));
  return edit(ctx, user, zone, changesOf(zone, wanted), checkZone(zone, changes));
}

function rrsets(ctx: Context, zone: StoredZone) {
  const name = ctx.query.get("name")?.toLowerCase();
  const search = (ctx.query.get("search") ?? "").toLowerCase();
  const type = ctx.query.get("type") ?? "";
  const views = [...zone.sets.values()]
    .filter((s) => name === undefined || s.name === name)
    .filter((s) => s.name.includes(search) && (type === "" || s.type === type))
    .sort((a, b) => compareNames(a.name, b.name) || order(a.type) - order(b.type))
    .flatMap((s) => viewRRset(zone, s.name, s.type) ?? [])
    .filter((v) => ctx.query.get("active") !== "false" || !v.active);
  return paginate(views, ctx);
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
  const changes = changesOf(zone, restored(zone, body).values());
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

const rank: Record<Role, number> = { viewer: 0, editor: 1, administrator: 2 };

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
  const own = body.zones === null && !user.administrator ? user.permissions.map((p) => p.role) : [];
  const best = [...reach, ...own].filter((r) => r !== undefined);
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

function status(): Status {
  const { server } = scenario.get();
  const total = state.servers.length - 1;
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
    warnings: scenario.get().warning
      ? [{ code: "backup_disabled", detail: "No copy of the data is being made." }]
      : [],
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
  const [section, extra] = rest;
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
      return rrsets(ctx, zone);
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
    default:
      throw new Failure("route_not_found", "The API has no such path.");
  }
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
  if (first === "status") return status();
  const { responses } = scenario.get();
  if (responses === "failing") {
    throw new Failure("storage_unavailable", "The server could not read its database.");
  }
  switch (first) {
    case "zones":
      return second === undefined ? zones(ctx, user) : zoneRoutes(ctx, user, second, rest);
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
  return method !== "GET" && !path.endsWith("/session") && !path.endsWith("?dry_run=true");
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
