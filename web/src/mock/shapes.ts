import type * as api from "../api/types";
import type { Trusted } from "../untrusted";

/** The shapes of the API as who answers sees them: every text is its own, a plain string. */
export type AccessEntry = Trusted<api.AccessEntry>;
export type Account = Trusted<api.Account>;
export type AuditEntry = Trusted<api.AuditEntry>;
export type Batch = Trusted<api.Batch>;
export type Dnssec = Trusted<api.Dnssec>;
export type HistoryChange = Trusted<api.HistoryChange>;
export type Permission = Trusted<api.Permission>;
export type Problem = Trusted<api.Problem>;
export type ProblemItem = Trusted<api.ProblemItem>;
export type RRset = Trusted<api.RRset>;
export type RRsetValue = Trusted<api.RRsetValue>;
export type Server = Trusted<api.Server>;
export type Status = Trusted<api.Status>;
export type Token = Trusted<api.Token>;
export type TsigKey = Trusted<api.TsigKey>;
export type User = Trusted<api.User>;
export type Zone = Trusted<api.Zone>;
export type {
  Change,
  Denial,
  DnssecAction,
  DnssecState,
  NewToken,
  NewTsigKey,
  NewZone,
  Origin,
  Page,
  RestoreTarget,
  Role,
  SyncState,
} from "../api/types";
