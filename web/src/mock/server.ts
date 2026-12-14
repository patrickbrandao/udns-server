import { statusOf, type ProblemCode } from "../api/problem";
import type { Transport } from "../api/transport";
import type {
  Account,
  Change,
  DnssecAction,
  Dnssec,
  HistoryChange,
  NewToken,
  NewTsigKey,
  NewZone,
  Page,
  Problem,
  RestoreTarget,
  Role,
  Status,
  User,
  Zone,
} from "./shapes";
import { contactError, contactName } from "../dns/mailbox";
import { compareNames, nameError } from "../dns/names";
import { checkZone, passwordProblem } from "./rules";
import { scenario } from "./scenario";
import {
  applyBatch,
  createState,
  fakeHex,
  isoAt,
  newKey,
  newZone,
  nextVersion,
  setKey,
  viewSet,
  type BatchInfo,
  type State,
  type StoredChange,
  type StoredUser,
  type StoredZone,
} from "./state";

/**
 * A simulated API with the routes, permissions and errors of specs/009 and 010. Everything
 * lives in memory: reloading the page starts again.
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

class Failure extends Error {
  readonly problem: Problem;
  constructor(
    code: ProblemCode,
    detail: string,
    extra: Partial<Problem> = {},
    /** Seconds to wait before another attempt. */
    readonly wait?: number,
  ) {
    super(detail);
    const status = statusOf(code);
    this.problem = { type: "about:blank", title: detail, status, code, detail, ...extra };
  }
}

const notFound = () => new Failure("not_found", "Not found, or not visible to this account.");
const invalid = (field: string, detail: string) =>
  new Failure("invalid_request", detail, { errors: [{ index: null, field, detail }] });

interface Context {
  method: string;
  /** Decoded segments after /api/v1. */
  path: string[];
  query: URLSearchParams;
  body: unknown;
  ifMatch: string | null;
  /** It has the header that a page of another site cannot send. */
  fromInterface: boolean;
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

function requireMatch(ctx: Context, version: number | string): void {
  if (ctx.ifMatch === null) {
    throw new Failure("version_required", "Send the version you read in If-Match.");
  }
  if (ctx.ifMatch !== `"${String(version)}"`) {
    throw new Failure("version_conflict", "It was changed after you read it.");
  }
}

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
    id: `a${String(nextVersion(state))}`,
    time: isoAt(0),
    account: user.username,
    ip: "192.0.2.200",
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
  const { active, created_at, last_login_at, version } = user;
  return { ...account(user), active, created_at, last_login_at, version };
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
    rrsets: zone.sets.size,
    inactive: [...zone.sets.values()].filter((s) => !viewSet(zone, s).active).length,
    serial: Math.floor(Date.parse(zone.updated_at) / 1000),
    updated_at: zone.updated_at,
    dnssec: zone.dnssec.state,
    query_log: zone.queryLog,
    stale_challenges: stale.map((s) => s.name),
    version: String(zone.version),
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

function session(ctx: Context): Account | undefined {
  if (ctx.method === "DELETE") {
    state.session = null;
    return undefined;
  }
  const { username, password } = ctx.body as { username: string; password: string };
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
  user.last_login_at = isoAt(0);
  return account(user);
}

function me(ctx: Context, user: StoredUser): Account {
  if (ctx.method === "PUT") {
    const { current, password } = ctx.body as { current: string; password: string };
    if (current !== user.password) throw invalid("current", "The current password is wrong.");
    const problem = passwordProblem(user.username, password);
    if (problem !== undefined) throw invalid("password", problem);
    if (password === current) throw invalid("password", "Choose a password you were not using.");
    user.password = password;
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
  const body = ctx.body as NewZone;
  const name = body.name.trim().toLowerCase().replace(/\.$/, "");
  const badName = nameError(name);
  if (badName !== undefined) throw invalid("name", badName);
  if (state.zones.has(name)) {
    throw new Failure("zone_exists", `The zone ${name} already exists.`, {
      errors: [{ index: null, field: "name", detail: `The zone ${name} already exists.` }],
    });
  }
  for (const server of body.nameservers) {
    const problem = nameError(server);
    if (problem !== undefined) throw invalid("nameservers", `${server}: ${problem}`);
  }
  if (body.nameservers.length === 0) throw invalid("nameservers", "Enter a name server.");
  const badContact = contactError(body.contact);
  if (badContact !== undefined) throw invalid("contact", badContact);
  // The API has the contact as it is in the SOA record: only people type an address.
  if (contactName(body.contact) !== body.contact) {
    throw invalid("contact", "Enter the contact as a name, such as hostmaster.example.net.");
  }
  const zone = newZone(state, name, body.nameservers, body.contact, byWeb(user));
  audit(user, "zone.create", name);
  return viewZone(user, zone);
}

/** Pretends that somebody else saved the same record sets a moment ago. */
function interfere(user: StoredUser, zone: StoredZone, changes: Change[]): void {
  const author = user.username === "admin" ? "editor" : "admin";
  const info: BatchInfo = { time: isoAt(0), author, origin: "api", server: "ns2" };
  applyBatch(
    state,
    zone,
    info,
    changes.map(({ name, type, records }) => {
      const value = zone.sets.get(setKey(name, type))?.value;
      const ttl = value?.ttl === 900 ? 600 : 900;
      return { name, type, value: { ttl, records: value?.records ?? records ?? [] } };
    }),
  );
}

function batches(ctx: Context, user: StoredUser, zone: StoredZone) {
  requireEditor(user, zone);
  const { changes } = ctx.body as { changes: Change[] };
  if (changes.length < 1 || changes.length > 1000) {
    throw new Failure("invalid_request", "A batch has from 1 to 1000 changes.");
  }
  if (scenario.get().conflictNext) {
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
  const errors = checkZone(zone, changes);
  if (errors.length > 0) {
    throw new Failure("invalid_zone", "The zone would not be valid with these changes.", {
      errors,
    });
  }
  return applyBatch(
    state,
    zone,
    byWeb(user),
    changes.map((c) => ({
      name: c.name,
      type: c.type,
      value: c.op === "delete" ? null : { ttl: c.ttl ?? 3600, records: c.records ?? [] },
    })),
  );
}

function rrsets(ctx: Context, zone: StoredZone) {
  const name = (ctx.query.get("name") ?? "").toLowerCase();
  const type = ctx.query.get("type") ?? "";
  const views = [...zone.sets.values()]
    .filter((s) => s.name.includes(name) && (type === "" || s.type === type))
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

function history(ctx: Context, zone: StoredZone) {
  const name = (ctx.query.get("name") ?? "").trim().toLowerCase();
  const items = zone.history.filter(
    (b) => name === "" || b.changes.some((c) => c.name.includes(name)),
  );
  return paginate(items, ctx);
}

function restore(ctx: Context, user: StoredUser, zone: StoredZone) {
  const body = ctx.body as RestoreTarget & { dry_run?: boolean };
  if (!body.dry_run) {
    requireEditor(user, zone);
    requireMatch(ctx, zone.version);
  }
  const position = zone.history.findIndex((b) => b.id === body.batch);
  const batch = zone.history[position];
  if (batch === undefined) throw notFound();

  const wanted = new Map<string, StoredChange>();
  if (body.scope === "instant") {
    // Undo every later batch, from the newest to the oldest.
    for (const later of zone.history.slice(0, position)) {
      for (const c of later.changes.filter((item) => item.applied)) {
        wanted.set(setKey(c.name, c.type), { name: c.name, type: c.type, value: c.before });
      }
    }
  } else {
    for (const c of batch.changes.filter((item) => item.applied)) {
      if (body.scope === "rrset" && (c.name !== body.name || c.type !== body.type)) continue;
      wanted.set(setKey(c.name, c.type), { name: c.name, type: c.type, value: c.before });
    }
  }
  const changes: HistoryChange[] = [...wanted.values()].flatMap(({ name, type, value }) => {
    const before = zone.sets.get(setKey(name, type))?.value ?? null;
    if (JSON.stringify(before) === JSON.stringify(value)) return [];
    return [{ name, type, before, after: value, applied: true }];
  });
  if (body.dry_run) return { changes, version: String(zone.version) };
  const errors = checkZone(
    zone,
    changes.map((c) => ({
      op: c.after === null ? "delete" : "put",
      name: c.name,
      type: c.type,
      version: null,
      ...c.after,
    })),
  );
  if (errors.length > 0) {
    throw new Failure("invalid_zone", errors[0]?.detail ?? "", { errors });
  }
  return applyBatch(
    state,
    zone,
    byWeb(user),
    changes.map((c) => ({ name: c.name, type: c.type, value: c.after })),
  );
}

/** Moves the DNSSEC process forward when a waiting period has ended (specs/006). */
function advance(zone: StoredZone): void {
  const { dnssec } = zone;
  if (dnssec.wait_until === null || Date.parse(dnssec.wait_until) > Date.now()) return;
  dnssec.wait_until = null;
  dnssec.version = nextVersion(state);
  if (dnssec.state === "disabling") {
    Object.assign(dnssec, { state: "unsigned", denial: null, keys: [], step: null });
  } else if (dnssec.step === 2) {
    dnssec.step = 3;
  } else if (dnssec.step === 4) {
    dnssec.state = "active";
    dnssec.step = null;
    dnssec.keys = dnssec.keys.slice(1).map((k) => ({ ...k, state: "active" }));
  }
}

function viewDnssec(zone: StoredZone): Dnssec {
  advance(zone);
  const { state: current, denial, keys, step, wait_until, version } = zone.dnssec;
  return {
    state: current,
    denial,
    keys: keys.map(({ key_tag, algorithm, state: keyState, created_at }) => ({
      key_tag,
      algorithm,
      state: keyState,
      created_at,
    })),
    ds: keys.map((k, i) => ({
      key_tag: k.key_tag,
      algorithm: k.algorithm,
      digest_type: 2,
      digest: k.digest,
      use: i === 0 ? "current" : "new",
    })),
    step,
    wait_until,
    can_cancel: current === "rolling" && (step ?? 0) <= 3,
    version: String(version),
  };
}

function dnssec(ctx: Context, user: StoredUser, zone: StoredZone, action?: string) {
  const view = viewDnssec(zone);
  if (action === undefined) return view;
  requireAdministrator(user);
  requireMatch(ctx, view.version);
  const body = ctx.body as { denial?: "nsec" | "nsec3"; ds_ttl?: number };
  const current = zone.dnssec;
  const allowed: Record<DnssecAction, boolean> = {
    enable: current.state === "unsigned",
    "confirm-ds":
      current.state === "awaiting_ds" || (current.state === "rolling" && current.step === 3),
    "roll-key": current.state === "active",
    cancel: view.can_cancel,
    disable: current.state === "active" || current.state === "awaiting_ds",
    "confirm-ds-removed": current.state === "disabling" && current.wait_until === null,
    "set-denial": current.state === "active" || current.state === "awaiting_ds",
  };
  if (!(action in allowed)) throw notFound();
  if (!allowed[action as DnssecAction]) {
    throw new Failure("dnssec_wrong_state", "The zone is not in the right state for this action.");
  }
  const wait = isoAt((body.ds_ttl ?? 86400) * 1000);
  switch (action as DnssecAction) {
    case "enable":
      current.state = "awaiting_ds";
      current.denial = body.denial ?? "nsec3";
      current.keys = [newKey(zone.name, String(nextVersion(state)), "active", isoAt(0))];
      break;
    case "confirm-ds":
      if (current.state === "awaiting_ds") current.state = "active";
      else {
        current.step = 4;
        current.wait_until = wait;
      }
      break;
    case "roll-key": {
      const longest = Math.max(...[...zone.sets.values()].map((s) => s.value.ttl));
      current.state = "rolling";
      current.step = 2;
      current.wait_until = isoAt(longest * 1000);
      current.keys = [
        ...current.keys.map((k) => ({ ...k, state: "being replaced" })),
        newKey(zone.name, String(nextVersion(state)), "new", isoAt(0)),
      ];
      break;
    }
    case "cancel":
      current.state = "active";
      current.step = null;
      current.wait_until = null;
      current.keys = current.keys.slice(0, 1).map((k) => ({ ...k, state: "active" }));
      break;
    case "disable":
      current.state = "disabling";
      break;
    case "confirm-ds-removed":
      current.wait_until = wait;
      break;
    case "set-denial":
      current.denial = body.denial ?? "nsec3";
      break;
  }
  current.version = nextVersion(state);
  audit(user, `dnssec.${action.replaceAll("-", "_")}`, zone.name);
  return viewDnssec(zone);
}

function tsigKeys(ctx: Context, user: StoredUser, zone: StoredZone, id?: string) {
  requireEditor(user, zone);
  if (ctx.method === "GET") return paginate(zone.tsigKeys, ctx);
  if (ctx.method === "DELETE") {
    const key = zone.tsigKeys.find((k) => k.id === id);
    if (key === undefined) throw notFound();
    requireMatch(ctx, key.version);
    zone.tsigKeys = zone.tsigKeys.filter((k) => k !== key);
    audit(user, "tsig_key.delete", key.name);
    return undefined;
  }
  const body = ctx.body as NewTsigKey;
  const problem = nameError(body.name);
  if (problem !== undefined) throw invalid("name", problem);
  if (zone.tsigKeys.some((k) => k.name === body.name)) {
    throw invalid("name", "This zone already has a key with this name.");
  }
  const key = {
    ...body,
    id: `tsig${String(nextVersion(state))}`,
    owner: user.username,
    created_at: isoAt(0),
    version: "1",
  };
  zone.tsigKeys = [...zone.tsigKeys, key];
  audit(user, "tsig_key.create", key.name);
  return { ...key, secret: `simulated-${fakeHex(key.id, 32)}` };
}

const rank: Record<Role, number> = { viewer: 0, editor: 1, administrator: 2 };

function tokens(ctx: Context, user: StoredUser, id?: string) {
  if (ctx.method === "GET") return paginate(user.tokens, ctx);
  if (ctx.method === "DELETE") {
    const token = user.tokens.find((t) => t.id === id);
    if (token === undefined) throw notFound();
    requireMatch(ctx, token.version);
    user.tokens = user.tokens.filter((t) => t !== token);
    audit(user, "token.delete", token.name);
    return undefined;
  }
  const body = ctx.body as NewToken;
  if (body.name.trim() === "") throw invalid("name", "Enter a name.");
  if (user.tokens.some((t) => t.name === body.name)) {
    throw invalid("name", "You already have a token with this name.");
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
    id: `tok${String(nextVersion(state))}`,
    created_at: isoAt(0),
    last_used_at: null,
    version: "1",
  };
  user.tokens = [...user.tokens, token];
  audit(user, "token.create", token.name);
  return { ...token, token: `simulated-${fakeHex(token.id, 40)}` };
}

function users(ctx: Context, admin: StoredUser, rest: string[]) {
  requireAdministrator(admin);
  const [username, section, zoneName] = rest;
  if (username === undefined) {
    if (ctx.method === "GET") {
      const all = [...state.users.values()].sort((a, b) => a.username.localeCompare(b.username));
      return paginate(all.map(publicUser), ctx);
    }
    const body = ctx.body as {
      username: string;
      email: string | null;
      administrator: boolean;
      password: string;
    };
    const name = body.username.trim().toLowerCase();
    if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(name)) {
      throw invalid("username", "Use letters, digits, dots, hyphens and underscores.");
    }
    if (state.users.has(name)) throw invalid("username", `The account ${name} already exists.`);
    const problem = passwordProblem(name, body.password);
    if (problem !== undefined) throw invalid("password", problem);
    const created: StoredUser = {
      username: name,
      email: body.email,
      administrator: body.administrator,
      active: true,
      must_change_password: true,
      created_at: isoAt(0),
      last_login_at: null,
      version: String(nextVersion(state)),
      password: body.password,
      permissions: [],
      tokens: [],
    };
    state.users.set(name, created);
    audit(admin, "user.create", name);
    return publicUser(created);
  }
  const user = state.users.get(username);
  if (user === undefined) throw notFound();
  if (section === "permissions") return permissions(ctx, admin, user, zoneName);
  if (ctx.method === "GET") return publicUser(user);

  requireMatch(ctx, user.version);
  const change = (ctx.body ?? {}) as Partial<User> & { password?: string };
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
    return undefined;
  }
  if (change.password !== undefined) {
    const problem = passwordProblem(user.username, change.password);
    if (problem !== undefined) throw invalid("password", problem);
    user.password = change.password;
    user.must_change_password = true;
    audit(admin, "user.password_reset", user.username);
  } else {
    Object.assign(user, change);
    audit(admin, "user.update", user.username);
  }
  user.version = String(nextVersion(state));
  return publicUser(user);
}

function permissions(ctx: Context, admin: StoredUser, user: StoredUser, zoneName?: string) {
  if (ctx.method === "GET") return paginate(user.permissions, ctx);
  const current = user.permissions.find((p) => p.zone === zoneName);
  if (current !== undefined) requireMatch(ctx, current.version);
  const others = user.permissions.filter((p) => p !== current);
  if (ctx.method === "DELETE") {
    if (current === undefined) throw notFound();
    user.permissions = others;
    audit(admin, "permission.delete", user.username, current.zone);
    return undefined;
  }
  if (zoneName === undefined || !state.zones.has(zoneName)) {
    throw invalid("zone", `There is no zone ${zoneName ?? ""}.`);
  }
  const { role } = ctx.body as { role: "editor" | "viewer" };
  const permission = { zone: zoneName, role, version: String(nextVersion(state)) };
  user.permissions = [...others, permission].sort((a, b) => a.zone.localeCompare(b.zone));
  audit(admin, "permission.set", user.username, `${role} in ${zoneName}`);
  return permission;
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
    pending: server === "synchronized" ? 0 : 17,
    query_log_until: state.queryLogUntil,
    debug_until: state.debugUntil,
  };
}

function servers(ctx: Context, user: StoredUser, id?: string) {
  requireAdministrator(user);
  if (ctx.method === "GET") {
    const { server } = scenario.get();
    const list = state.servers.map((s) => {
      if (s.self) return { ...s, state: server };
      if (server !== "isolated" || !s.connected) return s;
      return { ...s, state: "partial" as const, connected: false, lag_ms: null, pending: 17 };
    });
    return paginate(list, ctx);
  }
  const target = state.servers.find((s) => s.id === id);
  if (target === undefined) throw notFound();
  if (target.self) {
    throw new Failure("own_server", "A server cannot retire itself. Use another one.");
  }
  requireMatch(ctx, target.version);
  state.servers = state.servers.filter((s) => s !== target);
  audit(user, "server.retire", target.name);
  return undefined;
}

/** End of something that stays on for at most 72 hours (specs/014). */
function until(hours: number | null): string | null {
  if (hours === null) return null;
  if (!Number.isInteger(hours) || hours < 1 || hours > 72) {
    throw invalid("hours", "Choose from 1 to 72 hours.");
  }
  return isoAt(hours * hour);
}

function switchLog(ctx: Context, user: StoredUser, what: "debug" | "query_log") {
  requireAdministrator(user);
  const end = until((ctx.body as { hours: number | null }).hours);
  if (what === "debug") state.debugUntil = end;
  else state.queryLogUntil = end;
  audit(user, `${what}.${end === null ? "disable" : "enable"}`, "ns1");
  return what === "debug" ? { until: end } : status();
}

function zoneRoutes(ctx: Context, user: StoredUser, name: string | undefined, rest: string[]) {
  const zone = visibleZone(user, name);
  const [section, extra] = rest;
  switch (section) {
    case undefined:
      if (ctx.method === "DELETE") {
        requireAdministrator(user);
        requireMatch(ctx, zone.version);
        state.zones.delete(zone.name);
        for (const u of state.users.values()) {
          u.permissions = u.permissions.filter((p) => p.zone !== zone.name);
        }
        audit(user, "zone.delete", zone.name);
        return undefined;
      }
      return viewZone(user, zone);
    case "rrsets":
      return rrsets(ctx, zone);
    case "batches":
      return batches(ctx, user, zone);
    case "history":
      return history(ctx, zone);
    case "restore":
      return restore(ctx, user, zone);
    case "dnssec":
      return dnssec(ctx, user, zone, extra);
    case "tsig-keys":
      return tsigKeys(ctx, user, zone, extra);
    case "query-log": {
      requireAdministrator(user);
      requireMatch(ctx, zone.version);
      const { enabled, hours } = ctx.body as { enabled: boolean; hours: number | null };
      zone.queryLog = { enabled, until: enabled ? until(hours) : null };
      zone.version = nextVersion(state);
      audit(user, `zone.query_log.${enabled ? "enable" : "disable"}`, zone.name);
      return viewZone(user, zone);
    }
    default:
      throw notFound();
  }
}

function logPage<T extends { account: string | null }>(ctx: Context, user: StoredUser, all: T[]) {
  requireAdministrator(user);
  const name = (ctx.query.get("account") ?? "").trim().toLowerCase();
  return paginate(name === "" ? all : all.filter((e) => e.account?.includes(name)), ctx);
}

function route(ctx: Context): unknown {
  const [first, second, ...rest] = ctx.path;
  if (ctx.method !== "GET" && !ctx.fromInterface) {
    throw new Failure("forged_request", "This request did not come from the interface.");
  }
  if (first === "session") return session(ctx);
  const user = currentUser();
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
      return switchLog(ctx, user, "debug");
    case "query-log":
      return switchLog(ctx, user, "query_log");
    case "audit":
      return logPage(ctx, user, state.audit);
    case "access-log":
      return logPage(ctx, user, state.access);
    default:
      throw notFound();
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
    fromInterface: headers.has("X-UDNS-Request"),
  };
  try {
    const result = route(ctx);
    return result === undefined ? new Response(null, { status: 204 }) : Response.json(result);
  } catch (error) {
    if (!(error instanceof Failure)) throw error;
    return new Response(JSON.stringify(error.problem), {
      status: error.problem.status,
      headers: {
        "Content-Type": "application/problem+json",
        ...(error.wait === undefined ? {} : { "Retry-After": String(error.wait) }),
      },
    });
  }
}

/** Neither a reading, nor a session, nor the plan of a restoration. */
function isChange(path: string, { method = "GET", body }: RequestInit): boolean {
  if (method === "GET" || path.endsWith("/session")) return false;
  return !(typeof body === "string" && body.includes('"dry_run":true'));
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
