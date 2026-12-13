/**
 * Shapes of the API described in specs/009. They are written by hand only until the contract
 * exists: in phase F2 this file is generated from `openapi.yaml`.
 *
 * A string that a person can choose, or that the interface only shows, is `Untrusted` (see
 * untrusted.ts): the generated file must say the same of every string of an answer without a
 * format or a list of values. `string` is for identifiers, versions, instants and codes. A new
 * field also needs its check in shapes.ts: the compiler asks for it.
 */

import type { Raw, Untrusted } from "../untrusted";

/** A text in a request: typed by the person, or one of an answer that goes back as it came. */
export type Sent = string | Raw;

/** Role of an account in a zone, or of a token. */
export type Role = "administrator" | "editor" | "viewer";

/** A page of a list (cursor pagination). */
export interface Page<T> {
  items: T[];
  /** Cursor of the next page, or null on the last one. */
  next_cursor: string | null;
}

/** Error body (RFC 9457, `application/problem+json`). */
export interface Problem {
  type: string;
  title: Untrusted;
  status: number;
  detail?: Untrusted;
  /** Stable code for programs. */
  code: string;
  /** 422: what is wrong, item by item. */
  errors?: ProblemItem[];
  /** 412 on a batch: the items that changed, with their current value. */
  conflicts?: Conflict[];
}

export interface ProblemItem {
  /** Position of the change in the batch, or null when the error is about another field. */
  index: number | null;
  /** Name of the field, when the error is about one. */
  field: string | null;
  detail: Untrusted;
}

export interface Conflict {
  index: number;
  name: Untrusted;
  type: string;
  /** Value stored now, or null when the record set no longer exists. */
  current: RRset | null;
}

export interface Account {
  username: Untrusted;
  email: Untrusted | null;
  administrator: boolean;
  must_change_password: boolean;
}

export interface User extends Account {
  active: boolean;
  created_at: string;
  last_login_at: string | null;
  version: string;
}

export interface Permission {
  zone: Untrusted;
  role: "editor" | "viewer";
  version: string;
}

export type SyncState = "waiting" | "synchronized" | "delayed" | "partial" | "isolated";

/** State of the server that answers, shown on every screen. */
export interface Status {
  server: Untrusted;
  state: SyncState;
  /** Since when the server is in this state. */
  since: string;
  peers_total: number;
  peers_connected: number;
  /** Batches to receive and to send. */
  pending: number;
  /** End of the server-wide query logging, or null when it is off. */
  query_log_until: string | null;
  /** End of the debug mode, or null when it is off. */
  debug_until: string | null;
}

export type DnssecState = "unsigned" | "awaiting_ds" | "active" | "rolling" | "disabling";
export type Denial = "nsec3" | "nsec";

export interface Zone {
  name: Untrusted;
  /** Role of the current account in this zone. */
  role: Role;
  rrsets: number;
  /** Record sets kept inactive by the incompatibility rule (specs/008). */
  inactive: number;
  serial: number;
  updated_at: string;
  dnssec: DnssecState;
  query_log: { enabled: boolean; until: string | null };
  /** Names with ACME challenges older than 24 hours (specs/013). */
  stale_challenges: Untrusted[];
  version: string;
}

export interface NewZone {
  name: string;
  nameservers: string[];
  contact: string;
}

export interface RRset {
  /** Relative to the zone; "@" is the zone itself. */
  name: Untrusted;
  type: string;
  ttl: number;
  records: Untrusted[];
  active: boolean;
  version: string;
  updated_at: string;
  updated_by: Untrusted;
  /** Types at the same name that made this set inactive. */
  superseded_by: string[];
  /** Types at the same name that become active again if this set is deleted. */
  supersedes: string[];
}

export interface Change {
  op: "put" | "delete";
  name: Sent;
  type: string;
  ttl?: number;
  records?: Sent[];
  /** Version read before the edit; null when the set is new. */
  version: string | null;
}

export type Origin = "web" | "api" | "mcp" | "dns_update" | "cli";

export interface RRsetValue {
  ttl: number;
  records: Untrusted[];
}

export interface HistoryChange {
  name: Untrusted;
  type: string;
  before: RRsetValue | null;
  after: RRsetValue | null;
  /** False when a newer version of the same set, from another server, had already won. */
  applied: boolean;
}

export interface Batch {
  id: string;
  time: string;
  author: Untrusted;
  origin: Origin;
  server: Untrusted;
  changes: HistoryChange[];
}

export type RestoreTarget =
  | { scope: "rrset"; batch: string; name: Sent; type: string }
  | { scope: "batch"; batch: string }
  | { scope: "instant"; batch: string };

export interface RestorePlan {
  /** What changes, from the current value to the restored one. */
  changes: HistoryChange[];
  /** Version of the zone the plan was computed on, to send in If-Match. */
  version: string;
}

export interface DsRecord {
  key_tag: number;
  algorithm: number;
  digest_type: number;
  digest: Untrusted;
  /** Whether the registrar must already have it, or receives it in a key change. */
  use: "current" | "new";
}

export interface Dnssec {
  state: DnssecState;
  denial: Denial | null;
  keys: { key_tag: number; algorithm: number; state: Untrusted; created_at: string }[];
  ds: DsRecord[];
  /** Step of the key change, from 1 to 5 (specs/006), or null outside it. */
  step: number | null;
  /** End of the current waiting period, or null when a person must act. */
  wait_until: string | null;
  can_cancel: boolean;
  version: string;
}

export type DnssecAction =
  "enable" | "confirm-ds" | "roll-key" | "cancel" | "disable" | "confirm-ds-removed" | "set-denial";

export interface Token {
  id: string;
  name: Untrusted;
  role: Role;
  /** Zones the token reaches, or null for every zone of the account. */
  zones: Untrusted[] | null;
  acme_only: boolean;
  acme_name: Untrusted | null;
  created_at: string;
  expires_at: string | null;
  last_used_at: string | null;
  version: string;
}

/** A new token or key, with the value that is shown once. */
export type CreatedToken = Token & { token: Untrusted };
export type CreatedTsigKey = TsigKey & { secret: Untrusted };

export interface NewToken {
  name: string;
  role: Role;
  zones: string[] | null;
  acme_only: boolean;
  acme_name: string | null;
  expires_at: string | null;
}

export interface TsigKey {
  id: string;
  name: Untrusted;
  algorithm: "hmac-sha256" | "hmac-sha512";
  owner: Untrusted;
  acme_only: boolean;
  acme_name: Untrusted | null;
  created_at: string;
  expires_at: string | null;
  version: string;
}

export interface NewTsigKey {
  name: string;
  algorithm: TsigKey["algorithm"];
  acme_only: boolean;
  acme_name: string | null;
  expires_at: string | null;
}

export interface Server {
  id: string;
  name: Untrusted;
  /** True for the server that answers this request. */
  self: boolean;
  state: SyncState;
  addresses: Untrusted[];
  software: Untrusted;
  connected: boolean;
  /** Start of the current connection, or of the disconnection. */
  since: string;
  last_confirmed_at: string | null;
  pending: number;
  /** Delay of the last batches, in milliseconds. */
  lag_ms: number | null;
  warnings: Untrusted[];
  version: string;
}

export interface Debug {
  until: string | null;
}

export interface AuditEntry {
  id: string;
  time: string;
  account: Untrusted;
  ip: Untrusted;
  action: Untrusted;
  target: Untrusted;
  detail: Untrusted | null;
}

export interface AccessEntry {
  id: string;
  time: string;
  account: Untrusted | null;
  ip: Untrusted;
  method: Untrusted;
  route: Untrusted;
  status: number;
}
