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

export interface Drafts {
  list: Draft[];
  get: (key: string) => Draft | undefined;
  /** Adds or replaces changes. One that leaves the set as it was is dropped. */
  put: (...drafts: Draft[]) => void;
  remove: (...keys: string[]) => void;
  clear: () => void;
  /**
   * They were sent, and nobody said whether they were saved. It lives as long as they do, also
   * when the page with the records gives its place to another section of the zone.
   */
  unsure: boolean;
  setUnsure: (unsure: boolean) => void;
}

/** Changes waiting to be saved together, as one batch. */
export function useDrafts(): Drafts {
  const [items, setItems] = useState<ReadonlyMap<string, Draft>>(new Map());
  const [unsure, setUnsure] = useState(false);
  return useMemo(
    () => ({
      list: [...items.values()],
      get: (key) => items.get(key),
      put: (...drafts) => {
        setItems((previous) => {
          const next = new Map(previous);
          for (const draft of drafts) {
            if (sameValue(draft.base, draft.value)) next.delete(draftKey(draft));
            else next.set(draftKey(draft), draft);
          }
          return next;
        });
      },
      remove: (...keys) => {
        setItems((previous) => {
          const next = new Map(previous);
          for (const key of keys) next.delete(key);
          return next;
        });
      },
      clear: () => {
        setItems(new Map());
      },
      unsure,
      setUnsure,
    }),
    [items, unsure],
  );
}
