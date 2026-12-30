/**
 * What the pages know of the API. Every form comes from the contract, in contract.ts, which is
 * written from `openapi.yaml`; here is only what is of the client. A new field also needs its check
 * in shapes.ts: the compiler asks for it.
 */

import type { Sent, Untrusted } from "../untrusted";
import type {
  Conflict,
  DeleteChange,
  Finding,
  GroupDeleteChange,
  GroupInUseZoneRef,
  GroupPutChange,
  PutChange,
} from "./contract";

export type * from "./contract";
export type { Sent } from "../untrusted";

export type ImportZoneFormat =
  "auto" | "bind" | "route53" | "cloudflare" | "gcp" | "azure" | "technitium";

export type ImportGenerateMode = "dynamic" | "expand";

export interface ImportZoneInput {
  format?: ImportZoneFormat;
  content: Sent;
  overwrite?: boolean;
  generate_mode?: ImportGenerateMode;
}

export interface ImportZoneWarning {
  line?: number;
  name?: Untrusted;
  type?: Untrusted;
  message: Untrusted;
}

export interface ImportZoneResult {
  format: string;
  imported: number;
  generate_rules?: number;
  skipped: number;
  dry_run: boolean;
  warnings: ImportZoneWarning[];
}

export interface CloneZoneInput {
  target: Sent;
}

/** A page of a list (cursor pagination). */
export interface Page<T> {
  items: T[];
  /** Cursor of the next page, or null on the last one. */
  next_cursor: string | null;
}

/** One change of a batch. */
export type Change = PutChange | DeleteChange;

/** One change of a Record Group batch. */
export type GroupChange = GroupPutChange | GroupDeleteChange;

/**
 * An error as it could be read. It may come from who is in the middle, or have been made here, so
 * it has less than the one of the contract, and its code may be another one.
 */
export interface Problem {
  type: string;
  title: Untrusted;
  status: number;
  detail?: Untrusted;
  /** Stable code for programs. */
  code: string;
  /** What is wrong, item by item. */
  errors?: Finding[];
  /** 412 on a batch: the items that changed, with their current value. */
  conflicts?: Conflict[];
  /** 412 on anything else: the item as it is now. Nobody looked at it: see `currentUser`. */
  current?: unknown;
  /** 409 `dnssec_waiting`: when the action applies, or null while the wait has not begun. */
  available_at?: string | null;
  /** 409 `group_in_use`: total number of linked zones and named views. */
  zone_count?: number;
  /** 409 `group_in_use`: linked zones and named views visible to the caller. */
  zones?: GroupInUseZoneRef[];
}
