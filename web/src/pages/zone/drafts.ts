import { useMemo, useState } from "react";
import type { Change, EditResult, RRset, RRsetValue } from "../../api/types";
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

export function toChange({ name, type, base, value }: Draft): Change {
  const set = { name: raw(name), type };
  if (value !== null) {
    const { ttl, records } = value;
    return { op: "put", ...set, version: base?.version ?? null, ttl, records: records.map(raw) };
  }
  // `put` drops a change that deletes what does not exist, so there is always a version.
  return { op: "delete", ...set, version: base?.version ?? "" };
}

/** The set as it is after a save that had the change `sent`, or null when it was deleted. */
export function setAfter({ name, type, base, value }: Draft, result: EditResult): RRset | null {
  const change = result.changes.find((c) => raw(c.name ?? "") === raw(name) && c.type === type);
  // The set already had this value: its version is still the one that was read.
  if (change === undefined || result.batch === null) return base;
  // The server may write the records in another way.
  const now = change.after ?? value;
  if (value === null || now === null) return null;
  return {
    active: true,
    editable: true,
    inactive_reason: null,
    superseded_by: [],
    supersedes: [],
    updated_by: null,
    ...base,
    name,
    type,
    ...now,
    updated_at: new Date().toISOString(),
    version: result.batch,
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
  /** What the last saves made of each set, for a change that started before one of them ended. */
  saved: ReadonlyMap<string, Saved>;
}

interface Saved {
  /** The version that the set had before, or null when it did not exist. */
  from: string | null;
  now: RRset | null;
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
  /**
   * Takes out the changes that were saved, given as they were sent, with what became of each set.
   * One that was added or changed in the meantime was not sent, and stays: it now starts from what
   * was saved.
   */
  settle: (sent: Draft[], after: (draft: Draft) => RRset | null) => void;
  /** Keys of the ones that were sent, and nobody said whether they were saved. */
  unsure: ReadonlySet<string>;
  setUnsure: (keys: string[]) => void;
  failure: SaveFailure | undefined;
  setFailure: (failure: SaveFailure) => void;
}

const nothing: Pending = {
  items: new Map(),
  unsure: new Set(),
  failure: undefined,
  saved: new Map(),
};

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

/** A change that started from a set that was saved in the meantime starts from what was saved. */
function rebase(saved: Pending["saved"], draft: Draft): Draft {
  const known = saved.get(draftKey(draft));
  if (known?.from !== (draft.base?.version ?? null)) return draft;
  return { ...draft, base: known.now };
}

function put(previous: Pending, drafts: Draft[]): Pending {
  const rebased = drafts.map((draft) => rebase(previous.saved, draft));
  const back = rebased.filter((draft) => sameValue(draft.base, draft.value));
  const start = previous.items.size === 0 ? { ...nothing, saved: previous.saved } : previous;
  return change(start, back.map(draftKey), rebased);
}

function settle(previous: Pending, sent: Draft[], after: (draft: Draft) => RRset | null): Pending {
  const saved = new Map(previous.saved);
  for (const draft of sent) {
    saved.set(draftKey(draft), { from: draft.base?.version ?? null, now: after(draft) });
  }
  const left = [...previous.items.values()].filter((draft) => !sent.includes(draft));
  return put({ ...nothing, saved }, left);
}

/** Changes waiting to be saved together, as one batch. */
export function useDrafts(): Drafts {
  const [pending, setPending] = useState(nothing);
  // They never change, for what is drawn again only when something that it uses does.
  const [actions] = useState(() => ({
    put: (...drafts: Draft[]) => {
      setPending((previous) => put(previous, drafts));
    },
    remove: (...keys: string[]) => {
      setPending((previous) => change(previous, keys));
    },
    clear: () => {
      setPending(nothing);
    },
    settle: (sent: Draft[], after: (draft: Draft) => RRset | null) => {
      setPending((previous) => settle(previous, sent, after));
    },
    setUnsure: (keys: string[]) => {
      setPending((previous) => ({ ...previous, unsure: new Set(keys) }));
    },
    setFailure: (failure: SaveFailure) => {
      // What the server has now comes with the failure: it counts more than what was saved before.
      setPending((previous) => ({ ...previous, failure, saved: new Map() }));
    },
  }));
  return useMemo(
    () => ({
      ...actions,
      list: [...pending.items.values()],
      get: (key: string) => pending.items.get(key),
      unsure: pending.unsure,
      failure: pending.failure,
    }),
    [actions, pending],
  );
}
