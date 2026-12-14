import { useMemo, useState } from "react";

/** What is typed in each field that the person changed, and what the server had when she started. */
type Edited<T> = { [K in keyof T]?: { value: T[K]; from: T[K] } };

interface State<T> {
  edited: Edited<T>;
  /** The answer of the server that these were compared with, and what it has. */
  read: object;
  server: T;
  /**
   * While a save is in progress, and after one without an answer, nobody knows what the server
   * has: going back to the value that was read is then a change like any other.
   */
  open: "no" | "sending" | "unknown";
}

export interface Edits<T> {
  /** What the fields show: what the person changed, and the rest as the server has it now. */
  values: T;
  set: <K extends keyof T>(field: K, value: T[K]) => void;
  /** What has to change in the server, and only it: this is what is sent. */
  changes: Partial<T>;
  /**
   * Whether somebody else gave the field another value after the person started to change it. The
   * form shows that value beside the one that is typed.
   */
  isDisputed: (field: keyof T) => boolean;
  /** A save is in progress. It ends in `settle` or in `fail`. */
  start: () => void;
  /**
   * The server has `now`, after it took `sent`, or refused it with what it has. What was typed
   * since then stays, as a change to what there is now.
   */
  settle: (sent: Partial<T>, now: T) => void;
  /** Nothing was saved, or it is unknown. */
  fail: (unknown: boolean) => void;
}

const clean = <V>(value: V): V => (typeof value === "string" ? (value.trim() as V) : value);

/** The spaces around a text do not count: no field of the API has them. */
function same(a: unknown, b: unknown): boolean {
  return clean(a) === clean(b);
}

/** The edits that are still different from what the server has. */
function differing<T>(edited: Edited<T>, server: T): Edited<T> {
  const left = { ...edited };
  for (const field of Object.keys(edited) as (keyof T)[]) {
    const edit = edited[field];
    if (edit !== undefined && same(edit.value, server[field])) Reflect.deleteProperty(left, field);
  }
  return left;
}

/**
 * The fields of a form about something that the server has, and that somebody else may change at
 * the same time. `server` is what was read last. A field that the person does not touch always
 * follows it. One that the person changed stays as it was typed, until it is saved. So saving never
 * undoes what somebody else did to another field.
 *
 * `read` is the answer that `server` comes from: another one at each reading, and the same until
 * the next.
 */
export function useEdits<T extends object>(server: T, read: object): Edits<T> {
  const [state, setState] = useState<State<T>>({ edited: {}, read, server, open: "no" });
  let now = state;
  if (state.read !== read) {
    const open = state.open === "sending" ? "sending" : "no";
    const edited = open === "no" ? differing(state.edited, server) : state.edited;
    now = { edited, read, server, open };
    setState(now);
  }
  const { edited, open } = now;

  const values = { ...server };
  const changes: Partial<T> = {};
  for (const field of Object.keys(edited) as (keyof T)[]) {
    const edit = edited[field];
    if (edit === undefined) continue;
    values[field] = edit.value;
    if (open !== "no" || !same(edit.value, server[field])) changes[field] = clean(edit.value);
  }
  const actions = useMemo(
    () => ({
      start: () => {
        setState((previous) => ({ ...previous, open: "sending" }));
      },
      settle: (sent: Partial<T>, next: T) => {
        setState((previous) => {
          const left = differing(previous.edited, next);
          for (const field of Object.keys(left) as (keyof T)[]) {
            const edit = left[field];
            if (edit === undefined || !(field in sent)) continue;
            // The server may write what was sent in another way.
            if (same(edit.value, sent[field])) Reflect.deleteProperty(left, field);
            else left[field] = { ...edit, from: next[field] };
          }
          return { ...previous, edited: left, open: "no" };
        });
      },
    }),
    [],
  );
  return {
    values,
    changes,
    ...actions,
    set: (field, value) => {
      setState((previous) => {
        const { [field]: before, ...others } = previous.edited;
        // As it was: the field follows the server again.
        const left = previous.open === "no" && value === server[field];
        const edit = { value, from: before === undefined ? server[field] : before.from };
        return {
          ...previous,
          edited: (left ? others : { ...previous.edited, [field]: edit }) as Edited<T>,
        };
      });
    },
    isDisputed: (field) => {
      const edit = edited[field];
      return (
        edit !== undefined && !same(edit.from, server[field]) && !same(edit.value, server[field])
      );
    },
    fail: (unknown) => {
      setState((previous) =>
        unknown
          ? { ...previous, open: "unknown" }
          : // With what was read last, also while the save was on its way.
            { ...previous, edited: differing(previous.edited, previous.server), open: "no" },
      );
    },
  };
}
