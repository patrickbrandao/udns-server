import { useMemo, useState } from "react";
import type { Change, RRset, RRsetValue } from "../../api/types";
import { keyOf, raw, type AnyText, type Untrusted } from "../../untrusted";

/** A change to a record set that was not sent yet. */
export interface Draft {
  name: Untrusted;
  type: string;
  /** The set as it was read, or null when it is new. */
  base: RRset | null;
  /** The new value, or null to delete the set. */
  value: RRsetValue | null;
}

export function draftKey(item: { name: AnyText; type: string }): string {
  return keyOf(item.name, item.type);
}

export function sameValue(a: RRsetValue | null, b: RRsetValue | null): boolean {
  if (a === null || b === null) return a === b;
  return (
    a.ttl === b.ttl &&
    a.records.length === b.records.length &&
    a.records.every((r, i) => r === b.records[i])
  );
}

/**
 * Whether the server has already the value of a change. The records of a set have no order, and the
 * serial of an SOA record is of the server, which changes it at every save.
 */
export function isThere(current: RRsetValue | null, { type, value }: Draft): boolean {
  if (current === null || value === null) return current === value;
  const inOrder = ({ records }: RRsetValue) =>
    records
      .map((r) => (type === "SOA" ? keyOf(r).split(space).toSpliced(2, 1).join(space) : keyOf(r)))
      .sort()
      .join("\n");
  return current.ttl === value.ttl && inOrder(current) === inOrder(value);
}

/** A space, as it is in a key. */
const space = keyOf(" ");

export function toChange(draft: Draft): Change {
  return {
    op: draft.value === null ? "delete" : "put",
    name: raw(draft.name),
    type: draft.type,
    version: draft.base?.version ?? null,
    ...(draft.value === null
      ? {}
      : { ttl: draft.value.ttl, records: draft.value.records.map(raw) }),
  };
}

/** Why the last attempt to save failed, tied to the changes it was about. */
export interface SaveFailure {
  error: unknown;
  /** Keys of the changes sent, in order: the API answers by position. */
  keys: string[];
  /** An attempt before this one ended without anybody saying whether they were saved. */
  unsure: boolean;
  /** How many of them the server already had, since that attempt: they are not pending anymore. */
  there: number;
}

/**
 * What is known of the changes lives as long as they do, also when the page with the records gives
 * its place to another section of the zone.
 */
interface Pending {
  items: ReadonlyMap<string, Draft>;
  unsure: ReadonlySet<string>;
  failure: SaveFailure | undefined;
}

export interface Drafts {
  list: Draft[];
  get: (key: string) => Draft | undefined;
  /**
   * Adds or replaces changes. One that leaves the set as it was is dropped. The first one starts
   * from nothing: what is known of others, saved or discarded, says nothing of it.
   */
  put: (...drafts: Draft[]) => void;
  remove: (...keys: string[]) => void;
  clear: () => void;
  /** Keys of the ones that were sent, and nobody said whether they were saved. */
  unsure: ReadonlySet<string>;
  setUnsure: (keys: string[]) => void;
  failure: SaveFailure | undefined;
  setFailure: (failure: SaveFailure) => void;
}

const nothing: Pending = { items: new Map(), unsure: new Set(), failure: undefined };

/** The same without the changes that `keys` names, or with `drafts` in the place of what they had. */
function change(previous: Pending, keys: string[], drafts: Draft[] = []): Pending {
  const items = new Map(previous.items);
  const unsure = new Set(previous.unsure);
  for (const draft of drafts) items.set(draftKey(draft), draft);
  for (const key of keys) {
    items.delete(key);
    unsure.delete(key);
  }
  return { ...previous, items, unsure };
}

/** Changes waiting to be saved together, as one batch. */
export function useDrafts(): Drafts {
  const [pending, setPending] = useState(nothing);
  return useMemo(
    () => ({
      list: [...pending.items.values()],
      get: (key) => pending.items.get(key),
      put: (...drafts) => {
        const back = drafts.filter((draft) => sameValue(draft.base, draft.value));
        setPending((previous) =>
          change(previous.items.size === 0 ? nothing : previous, back.map(draftKey), drafts),
        );
      },
      remove: (...keys) => {
        setPending((previous) => change(previous, keys));
      },
      clear: () => {
        setPending(nothing);
      },
      unsure: pending.unsure,
      setUnsure: (keys) => {
        setPending((previous) => ({ ...previous, unsure: new Set(keys) }));
      },
      failure: pending.failure,
      setFailure: (failure) => {
        setPending((previous) => ({ ...previous, failure }));
      },
    }),
    [pending],
  );
}
