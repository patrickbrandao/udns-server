import type * as api from "../api/types";
import type { Trusted } from "../untrusted";

/** The shapes of the API as who answers sees them: every text is its own, a plain string. */
export type AccessEntry = Trusted<api.AccessEntry>;
export type Account = Trusted<api.Account>;
export type AuditEntry = Trusted<api.AuditEntry>;
export type Batch = Trusted<api.Batch>;
export type Change = Trusted<api.Change>;
export type CreatedToken = Trusted<api.CreatedToken>;
export type CreatedTsigKey = Trusted<api.CreatedTsigKey>;
export type CreatedZones = Trusted<api.CreatedZones>;
export type Credentials = Trusted<api.Credentials>;
export type Dnssec = Trusted<api.Dnssec>;
export type EditResult = Trusted<api.EditResult>;
export type Finding = Trusted<api.Finding>;
export type HistoryChange = Trusted<api.HistoryChange>;
export type NewBatch = Trusted<api.NewBatch>;
export type NewToken = Trusted<api.NewToken>;
export type NewTsigKey = Trusted<api.NewTsigKey>;
export type NewUser = Trusted<api.NewUser>;
export type NewZones = Trusted<api.NewZones>;
export type PasswordChange = Trusted<api.PasswordChange>;
export type Permission = Trusted<api.Permission>;
export type Problem = Trusted<api.Problem>;
export type QueryEntry = Trusted<api.QueryEntry>;
export type RestoreTarget = Trusted<api.RestoreTarget>;
export type RRset = Trusted<api.RRset>;
export type RRsetValue = Trusted<api.RRsetValue>;
export type Server = Trusted<api.Server>;
export type Status = Trusted<api.Status>;
export type Token = Trusted<api.Token>;
export type TsigKey = Trusted<api.TsigKey>;
export type UserChange = Trusted<api.UserChange>;
export type User = Trusted<api.User>;
export type Zone = Trusted<api.Zone>;
export type ZoneOptionsChange = Trusted<api.ZoneOptionsChange>;
export type {
  Denial,
  DnssecAction,
  DnssecKey,
  DnssecOptions,
  DnssecState,
  NewView,
  Origin,
  Page,
  PermissionInput,
  Role,
  ServerSwitch,
  ServerSwitchChange,
  Switch,
  SyncState,
  View,
  ViewList,
  ViewUpdate,
  ZoneEcsChange,
  ZoneRole,
  ZoneSwitchChange,
} from "../api/types";
