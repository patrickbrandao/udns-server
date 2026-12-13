import type { Untrusted } from "../untrusted";
import type {
  AccessEntry,
  Account,
  AuditEntry,
  Batch,
  CreatedToken,
  CreatedTsigKey,
  Debug,
  Dnssec,
  DnssecState,
  DsRecord,
  HistoryChange,
  Page,
  Permission,
  RestorePlan,
  Role,
  RRset,
  RRsetValue,
  Server,
  Status,
  SyncState,
  Token,
  TsigKey,
  User,
  Zone,
} from "./types";

/*
 * The form of every answer of the API. The pages trust the types of types.ts, and what does not
 * have them, sent by another version of the server or by something on the way, would stop the
 * whole page in the middle of drawing it. So nothing gets in without passing here: client.ts
 * refuses an answer that does not, and problem.ts leaves out that part of an error.
 *
 * The compiler asks for a check of each field of types.ts, with its type. In phase F2 both files
 * come from `openapi.yaml`. Fields that are not known are accepted: they are of a newer version.
 */

export type Check<T> = (value: unknown) => value is T;

type Fields = Record<string, unknown>;

export const isObject = (value: unknown): value is Fields =>
  typeof value === "object" && value !== null && !Array.isArray(value);
export const isText = (value: unknown): value is string => typeof value === "string";
const isFree = (value: unknown): value is Untrusted => typeof value === "string";
export const isNumber = (value: unknown): value is number => typeof value === "number";
const isFlag = (value: unknown): value is boolean => typeof value === "boolean";
const instant =
  /^(\d{4})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])T([01]\d|2[0-3])(:[0-5]\d){2}(\.\d+)?(Z|[+-]([01]\d|2[0-3]):[0-5]\d)$/;
/**
 * An instant of RFC 3339, with its time zone and on a day that exists. What else `Date` takes for
 * one changes from browser to browser, and without the zone so does the instant. Without the
 * second 60 and the small letters that the RFC also allows, which `Date` does not have to read.
 */
const isInstant = (value: unknown): value is string => {
  if (typeof value !== "string") return false;
  const [, year, month, day] = instant.exec(value) ?? [];
  // The calendar repeats itself every 400 years, and `Date.UTC` takes the year 50 for 1950.
  const last = new Date(Date.UTC(2000 + (Number(year) % 400), Number(month), 0)).getUTCDate();
  return Number(day) <= last;
};
/** The answer of what has nothing to say (204). */
export const isNothing = (value: unknown): value is undefined => value === undefined;

const orNull =
  <T>(check: Check<T>): Check<T | null> =>
  (value): value is T | null =>
    value === null || check(value);

const listOf =
  <T>(check: Check<T>): Check<T[]> =>
  (value): value is T[] =>
    Array.isArray(value) && value.every(check);

/** One of these words: the pages have a text for each, and none for another one. */
const oneOf = <T extends string>(words: Record<T, true>): Check<T> => {
  const known = new Set(Object.keys(words));
  return (value): value is T => typeof value === "string" && known.has(value);
};

function objectOf<T>(fields: { [K in keyof T]-?: Check<T[K]> }): Check<T> {
  const checks = Object.entries<Check<unknown>>(fields);
  return (value): value is T =>
    isObject(value) && checks.every(([name, check]) => check(value[name]));
}

const pageOf = <T>(item: Check<T>): Check<Page<T>> =>
  objectOf<Page<T>>({ items: listOf(item), next_cursor: orNull(isText) });

const isRole = oneOf<Role>({ administrator: true, editor: true, viewer: true });
const isSyncState = oneOf<SyncState>({
  waiting: true,
  synchronized: true,
  delayed: true,
  partial: true,
  isolated: true,
});
const isDnssecState = oneOf<DnssecState>({
  unsigned: true,
  awaiting_ds: true,
  active: true,
  rolling: true,
  disabling: true,
});

const account = {
  username: isFree,
  email: orNull(isFree),
  administrator: isFlag,
  must_change_password: isFlag,
};
export const isAccount = objectOf<Account>(account);
export const isUser = objectOf<User>({
  ...account,
  active: isFlag,
  created_at: isInstant,
  last_login_at: orNull(isInstant),
  version: isText,
});
export const isUsers = pageOf(isUser);

export const isPermission = objectOf<Permission>({
  zone: isFree,
  role: oneOf({ editor: true, viewer: true }),
  version: isText,
});
export const isPermissions = pageOf(isPermission);

export const isStatus = objectOf<Status>({
  server: isFree,
  state: isSyncState,
  since: isInstant,
  peers_total: isNumber,
  peers_connected: isNumber,
  pending: isNumber,
  query_log_until: orNull(isInstant),
  debug_until: orNull(isInstant),
});
export const isDebug = objectOf<Debug>({ until: orNull(isInstant) });

export const isZone = objectOf<Zone>({
  name: isFree,
  role: isRole,
  rrsets: isNumber,
  inactive: isNumber,
  serial: isNumber,
  updated_at: isInstant,
  dnssec: isDnssecState,
  query_log: objectOf<Zone["query_log"]>({ enabled: isFlag, until: orNull(isInstant) }),
  stale_challenges: listOf(isFree),
  version: isText,
});
export const isZones = pageOf(isZone);

const value = { ttl: isNumber, records: listOf(isFree) };
export const isRRset = objectOf<RRset>({
  ...value,
  name: isFree,
  type: isText,
  active: isFlag,
  version: isText,
  updated_at: isInstant,
  updated_by: isFree,
  superseded_by: listOf(isText),
  supersedes: listOf(isText),
});
export const isRRsets = pageOf(isRRset);

const isValue = objectOf<RRsetValue>(value);
const isHistoryChange = objectOf<HistoryChange>({
  name: isFree,
  type: isText,
  before: orNull(isValue),
  after: orNull(isValue),
  applied: isFlag,
});
export const isBatch = objectOf<Batch>({
  id: isText,
  time: isInstant,
  author: isFree,
  origin: oneOf({ web: true, api: true, mcp: true, dns_update: true, cli: true }),
  server: isFree,
  changes: listOf(isHistoryChange),
});
export const isBatches = pageOf(isBatch);
export const isRestorePlan = objectOf<RestorePlan>({
  changes: listOf(isHistoryChange),
  version: isText,
});

export const isDnssec = objectOf<Dnssec>({
  state: isDnssecState,
  denial: orNull(oneOf({ nsec3: true, nsec: true })),
  keys: listOf(
    objectOf<Dnssec["keys"][number]>({
      key_tag: isNumber,
      algorithm: isNumber,
      state: isFree,
      created_at: isInstant,
    }),
  ),
  ds: listOf(
    objectOf<DsRecord>({
      key_tag: isNumber,
      algorithm: isNumber,
      digest_type: isNumber,
      digest: isFree,
      use: oneOf({ current: true, new: true }),
    }),
  ),
  step: orNull(isNumber),
  wait_until: orNull(isInstant),
  can_cancel: isFlag,
  version: isText,
});

const credential = {
  id: isText,
  name: isFree,
  acme_only: isFlag,
  acme_name: orNull(isFree),
  created_at: isInstant,
  expires_at: orNull(isInstant),
  version: isText,
};
const token = {
  ...credential,
  role: isRole,
  zones: orNull(listOf(isFree)),
  last_used_at: orNull(isInstant),
};
export const isTokens = pageOf(objectOf<Token>(token));
export const isCreatedToken = objectOf<CreatedToken>({ ...token, token: isFree });

const tsigKey = {
  ...credential,
  algorithm: oneOf<TsigKey["algorithm"]>({ "hmac-sha256": true, "hmac-sha512": true }),
  owner: isFree,
};
export const isTsigKeys = pageOf(objectOf<TsigKey>(tsigKey));
export const isCreatedTsigKey = objectOf<CreatedTsigKey>({ ...tsigKey, secret: isFree });

export const isServers = pageOf(
  objectOf<Server>({
    id: isText,
    name: isFree,
    self: isFlag,
    state: isSyncState,
    addresses: listOf(isFree),
    software: isFree,
    connected: isFlag,
    since: isInstant,
    last_confirmed_at: orNull(isInstant),
    pending: isNumber,
    lag_ms: orNull(isNumber),
    warnings: listOf(isFree),
    version: isText,
  }),
);

export const isAudit = pageOf(
  objectOf<AuditEntry>({
    id: isText,
    time: isInstant,
    account: isFree,
    ip: isFree,
    action: isFree,
    target: isFree,
    detail: orNull(isFree),
  }),
);
export const isAccessLog = pageOf(
  objectOf<AccessEntry>({
    id: isText,
    time: isInstant,
    account: orNull(isFree),
    ip: isFree,
    method: isFree,
    route: isFree,
    status: isNumber,
  }),
);
