import { useMemo, useRef, useState } from "react";
import { ApiError, mayBeDone } from "../../api/client";
import type { Change, Conflict, EditResult, RRset, RRsetValue } from "../../api/types";
import { compareNames } from "../../dns/names";
import { moment } from "../../hooks/moment";
import { keyOf, raw, type AnyText, type Untrusted } from "../../untrusted";

/** A change to a record set that was not sent yet. */
export interface Draft {
  name: Untrusted;
  type: string;
  /** The set as it was read, or null when it is new. */
  base: RRset | null;
  /** The new value, or null to delete the set. */
  value: RRsetValue | null;
  /**
   * The person gave up a change while it was being saved: this one brings back what there was. It
   * is for who reads it, and changes nothing of what is sent.
   */
  undone?: true;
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
 * Whether the change leaves the set as it was when it started. It is not one, unless nobody knows
 * what the server has: then it asks for that value all the same.
 */
export function isBack({ base, value }: Draft): boolean {
  return sameValue(base, value);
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

/** In the place of a version that nobody told. It is of no set, so the API answers with what there is. */
const noVersion = "none";

export function toChange({ name, type, base, value }: Draft): Change {
  const set = { name: raw(name), type };
  if (value !== null) {
    const { ttl, records } = value;
    return { op: "put", ...set, version: base?.version ?? null, ttl, records: records.map(raw) };
  }
  return { op: "delete", ...set, version: base?.version ?? noVersion };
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
    editable: true,
    updated_by: null,
    ...base,
    name,
    type,
    ...now,
    // The newest of the sets that cannot live together is the one that is answered.
    active: true,
    inactive_reason: null,
    superseded_by: [],
    supersedes: base ? [...base.supersedes, ...base.superseded_by] : [],
    updated_at: new Date().toISOString(),
    version: result.batch,
  };
}

/** Why the last attempt to save failed, tied to the changes it was about. */
export interface SaveFailure {
  error: unknown;
  /** The changes as they were sent, in order: the API answers by position. */
  sent: Draft[];
  /** An attempt before this one ended without anybody saying whether they were saved. */
  unsure: boolean;
  /** How many of them the server already had, since that attempt: they are not pending anymore. */
  there: number;
}

const versionOf = ({ base }: Draft): string | null => base?.version ?? null;

/** What the server has, when it refused the change because the set is not as it was read. */
function conflictIn(error: unknown, draft: Draft): Conflict | undefined {
  if (!(error instanceof ApiError)) return undefined;
  const key = draftKey(draft);
  return error.problem.conflicts?.find((c) => draftKey(c) === key);
}

/** The conflict of a change, while it starts from the version that the server refused. */
export function openConflict(failure: SaveFailure | undefined, draft: Draft): Conflict | undefined {
  if (failure === undefined) return undefined;
  const key = draftKey(draft);
  const refused = failure.sent.find((each) => draftKey(each) === key);
  if (refused === undefined || versionOf(refused) !== versionOf(draft)) return undefined;
  return conflictIn(failure.error, draft);
}

/**
 * The changes that the server already had when it refused to save them. The versions say that the
 * sets changed, and the ones with the value that was sent before, without an answer, are not in
 * conflict with anybody: there is nothing left to save of them.
 */
export function alreadyThere(sent: Draft[], unsure: ReadonlySet<string>, error: unknown): Draft[] {
  return sent.filter((draft) => {
    const conflict = conflictIn(error, draft);
    return (
      conflict !== undefined && unsure.has(draftKey(draft)) && isThere(conflict.current, draft)
    );
  });
}

/**
 * What is known of the changes lives as long as they do, also when the page with the records gives
 * its place to another section of the zone.
 */
interface Pending {
  items: ReadonlyMap<string, Draft>;
  /** The changes of the save in progress, as they were sent. */
  sending: ReadonlyMap<string, Draft>;
  unsure: ReadonlySet<string>;
  failure: SaveFailure | undefined;
  /** What the last saves made of each set, for a change that started before one of them ended. */
  saved: ReadonlyMap<string, Saved>;
  /** What the server said last of each set when it answered a save. */
  known: ReadonlyMap<string, Known>;
  /** How many saves ended with something saved. */
  saves: number;
  /** Incremented on every `reset()`: late answers from an earlier view are ignored. */
  epoch: number;
}

interface Saved {
  /** The version that the set had before, or null when it did not exist. */
  from: string | null;
  now: RRset | null;
}

interface Known {
  now: RRset | null;
  /** The moment of the answer: a reading that began after it is newer. */
  at: number;
}

export interface Drafts {
  list: Draft[];
  /**
   * The sets of a list whose reading began at that moment, as the server has them since the saves
   * that ended after it. The next reading may take long, or fail, and a change that started from
   * what is not there anymore would undo what was saved. `shows` says whether the list would have a
   * set that is not on it, and `whole` whether it is all of it.
   */
  current: (sets: RRset[], at: number, shows: (set: RRset) => boolean, whole: boolean) => RRset[];
  /** Changes when something was saved: the lists are read again. */
  saves: number;
  get: (key: string) => Draft | undefined;
  /**
   * How many changes were undone while they were being saved. When the save ends, the ones that it
   * made become changes of the list, which bring back what there was.
   */
  undone: number;
  /**
   * Adds or replaces changes. One that leaves the set as it was is dropped, when the server is
   * known to have it like that. The first one starts from nothing: what is known of others, saved
   * or discarded, says nothing of it.
   */
  put: (...drafts: Draft[]) => void;
  /** Gives up changes. What is being saved may be too late to stop: see `undone`. */
  remove: (...keys: string[]) => void;
  /** Gives up all of them, in the same way. */
  clear: () => void;
  /** Starts from scratch for another view: forgets pending changes and cached saves. */
  reset: () => void;
  /** A save is in progress. It ends in `settle` or in `fail`. */
  saving: boolean;
  /** Starts a save and returns its generation epoch, or null if a save is already running. */
  start: (sent: Draft[]) => number | null;
  /** Whether a generation epoch returned by `start` is still active (no `reset` happened since). */
  isCurrent: (epoch: number) => boolean;
  /**
   * The changes were saved. What became of each set is in `after`. A change that was not sent,
   * because the person made it in the meantime, stays: it now starts from what was saved.
   */
  settle: (sent: Draft[], after: (draft: Draft) => RRset | null, epoch?: number) => void;
  /** The changes were not saved, or nobody knows. */
  fail: (sent: Draft[], error: unknown, epoch?: number) => void;
  /** Keys of the ones that were sent, and nobody said whether they were saved. */
  unsure: ReadonlySet<string>;
  failure: SaveFailure | undefined;
}

/*
 * The functions below are each step of the life of the changes, from one state to the next. The
 * answer of a save may come at any moment between the others. At the end, what the server has is
 * the last thing that the person asked for, and never something that is not on the screen.
 */

const nothing: Pending = {
  items: new Map(),
  sending: new Map(),
  unsure: new Set(),
  failure: undefined,
  saved: new Map(),
  known: new Map(),
  saves: 0,
  epoch: 0,
};

/** Without any change, and with what is known of the sets. */
const emptied = ({ saved, known, saves, epoch }: Pending): Pending => ({
  ...nothing,
  saved,
  known,
  saves,
  epoch,
});

/** A change that started from a set that was saved in the meantime starts from what was saved. */
function rebase(saved: Pending["saved"], draft: Draft): Draft {
  const known = saved.get(draftKey(draft));
  if (known?.from !== versionOf(draft)) return draft;
  return { ...draft, base: known.now };
}

function put(previous: Pending, drafts: Draft[]): Pending {
  const idle = previous.items.size === 0 && previous.sending.size === 0;
  const from = idle ? emptied(previous) : previous;
  const { sending, unsure, failure, saved } = from;
  const items = new Map(previous.items);
  for (const draft of drafts) {
    const key = draftKey(draft);
    let next = rebase(saved, draft);
    // A new set equal to the one that was saved: somebody may have deleted that one since then.
    if (draft.base === null && isBack(next)) next = draft;
    const known =
      !sending.has(key) && !unsure.has(key) && openConflict(failure, next) === undefined;
    if (known && isBack(next)) items.delete(key);
    else items.set(key, next);
  }
  return { ...from, items };
}

function remove(previous: Pending, keys: Iterable<string>): Pending {
  const items = new Map(previous.items);
  const unsure = new Set(previous.unsure);
  for (const key of keys) {
    const draft = items.get(key);
    if (draft !== undefined && previous.sending.has(key)) {
      const { base } = draft;
      const value = base && { ttl: base.ttl, records: base.records };
      items.set(key, { ...draft, value, undone: true });
    } else {
      items.delete(key);
      unsure.delete(key);
    }
  }
  return { ...previous, items, unsure };
}

function clear(previous: Pending): Pending {
  if (previous.sending.size === 0) return emptied(previous);
  return { ...remove(previous, previous.items.keys()), failure: undefined };
}

function settle(
  previous: Pending,
  sent: Draft[],
  after: (draft: Draft) => RRset | null,
  at: number,
): Pending {
  const items = new Map(previous.items);
  const sending = new Map(previous.sending);
  const unsure = new Set(previous.unsure);
  const saved = new Map(previous.saved);
  const known = new Map(previous.known);
  for (const was of sent) {
    const key = draftKey(was);
    const now = after(was);
    saved.set(key, { from: versionOf(was), now });
    known.set(key, { now, at });
    sending.delete(key);
    unsure.delete(key);
    const draft = items.get(key);
    if (draft === undefined) continue;
    // One that goes back may have started from a list older than what was sent.
    const next = isBack(draft) ? { ...draft, base: now } : rebase(saved, draft);
    // Compared with what was saved: what there was before is another value now.
    if (sameValue(draft.value, was.value) || isBack(next)) items.delete(key);
    else items.set(key, next);
  }
  const saves = previous.saves + (sent.length > 0 ? 1 : 0);
  return { items, sending, unsure, saved, known, saves, failure: undefined, epoch: previous.epoch };
}

function fail(previous: Pending, sent: Draft[], error: unknown, at: number): Pending {
  const there = alreadyThere(sent, previous.unsure, error);
  const now = settle(previous, there, (draft) => conflictIn(error, draft)?.current ?? null, at);
  if (there.length === sent.length) return now;

  const keys = sent.map(draftKey);
  let unsure = now.unsure;
  if (sent.some((draft) => conflictIn(error, draft) !== undefined)) {
    // The ones in conflict are known now. The answer may have no room for all of them.
    const rest = sent.filter((draft) => conflictIn(error, draft) === undefined).map(draftKey);
    unsure = new Set(rest.filter((key) => now.unsure.has(key)));
  } else if (mayBeDone(error)) {
    unsure = new Set(keys);
  }
  const items = new Map(now.items);
  const known = new Map(now.known);
  for (const was of sent) {
    const key = draftKey(was);
    const conflict = conflictIn(error, was);
    if (conflict !== undefined) known.set(key, { now: conflict.current, at });
    const draft = items.get(key);
    // Undone, and it was not saved: there is nothing to bring back. What may be there since an
    // earlier attempt stays, and the conflict shows it.
    const left = unsure.has(key) || (previous.unsure.has(key) && conflict !== undefined);
    if (draft !== undefined && isBack(draft) && !left) items.delete(key);
  }
  const failure: SaveFailure = {
    error,
    sent,
    unsure: keys.some((key) => previous.unsure.has(key)),
    there: there.length,
  };
  // What the server has now comes with the failure: it counts more than what was saved before.
  return { ...now, items, sending: new Map(), unsure, failure, saved: new Map(), known };
}

/** See `Drafts.current`. */
function current(known: Pending["known"], ...args: Parameters<Drafts["current"]>): RRset[] {
  const [sets, at, shows, whole] = args;
  const newer = new Map([...known].filter(([, each]) => each.at > at));
  if (newer.size === 0) return sets;
  const list = sets.flatMap((set) => {
    const key = draftKey(set);
    const found = newer.get(key);
    newer.delete(key);
    return found === undefined ? [set] : found.now === null ? [] : [found.now];
  });
  for (const { now } of newer.values()) {
    if (now === null || !shows(now)) continue;
    const place = list.findIndex((set) => compareNames(keyOf(now.name), keyOf(set.name)) < 0);
    if (place >= 0) list.splice(place, 0, now);
    else if (whole) list.push(now);
  }
  return list;
}

/** Changes waiting to be saved together, as one batch. */
export function useDrafts(): Drafts {
  const [pending, setPending] = useState(nothing);
  const epochRef = useRef(0);
  const sendingRef = useRef(false);
  // They never change, for what is drawn again only when something that it uses does.
  const [actions] = useState(() => ({
    put: (...drafts: Draft[]) => {
      setPending((previous) => put(previous, drafts));
    },
    remove: (...keys: string[]) => {
      setPending((previous) => remove(previous, keys));
    },
    clear: () => {
      setPending(clear);
    },
    reset: () => {
      epochRef.current += 1;
      sendingRef.current = false;
      const epoch = epochRef.current;
      setPending({ ...nothing, epoch });
    },
    start: (sent: Draft[]): number | null => {
      if (sendingRef.current) return null;
      sendingRef.current = true;
      const epoch = epochRef.current;
      const sending = new Map(sent.map((draft) => [draftKey(draft), draft]));
      setPending((previous) => (previous.epoch === epoch ? { ...previous, sending } : previous));
      return epoch;
    },
    isCurrent: (epoch: number) => epochRef.current === epoch,
    settle: (sent: Draft[], after: (draft: Draft) => RRset | null, epoch?: number) => {
      if (epoch !== undefined && epochRef.current !== epoch) return;
      sendingRef.current = false;
      const at = moment();
      setPending((previous) =>
        epoch !== undefined && previous.epoch !== epoch
          ? previous
          : settle(previous, sent, after, at),
      );
    },
    fail: (sent: Draft[], error: unknown, epoch?: number) => {
      if (epoch !== undefined && epochRef.current !== epoch) return;
      sendingRef.current = false;
      const at = moment();
      setPending((previous) =>
        epoch !== undefined && previous.epoch !== epoch
          ? previous
          : fail(previous, sent, error, at),
      );
    },
  }));
  return useMemo(() => {
    const { items, sending, unsure, failure, known, saves } = pending;
    // While nobody knows whether it is too late to stop it, there is nothing to show of it.
    const isUndone = (draft: Draft) => isBack(draft) && sending.has(draftKey(draft));
    const list = [...items.values()].filter((draft) => !isUndone(draft));
    return {
      ...actions,
      list,
      get: (key: string) => {
        const draft = items.get(key);
        return draft === undefined || isUndone(draft) ? undefined : draft;
      },
      undone: items.size - list.length,
      saving: sending.size > 0,
      unsure,
      failure,
      saves,
      current: (...args: Parameters<Drafts["current"]>) => current(known, ...args),
    };
  }, [actions, pending]);
}
