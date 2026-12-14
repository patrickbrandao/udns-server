import { act, cleanup, renderHook } from "@testing-library/react";
import { expect, it } from "vitest";
import { ApiError } from "../../api/client";
import type { Conflict, EditResult, RRset, RRsetValue } from "../../api/types";
import { randomOf } from "../../test/random";
import { plain, untrusted, type AnyText } from "../../untrusted";
import {
  draftKey,
  isBack,
  openConflict,
  sameValue,
  setAfter,
  toChange,
  useDrafts,
  type Draft,
} from "./drafts";

/*
 * A person who edits, undoes, discards and edits again, and the answer of each save at any moment
 * of it: a success, a conflict, another refusal, or nothing. Somebody else writes at the same time.
 * At the end, the server has to have what the person asked for last.
 */

const names = ["a", "b", "c"];
const title = untrusted("No.");

/** The answer of a save, which the server already has and the page does not. */
type Answer = { sent: Draft[] } & ({ result: EditResult } | { error: unknown });

function person(seed: number) {
  const random = randomOf(seed);
  const steps: string[] = [];
  let count = 0;

  const server = new Map<string, RRset>();
  const valueOn = (key: string): RRsetValue | null => server.get(key) ?? null;
  const write = (key: string, name: string, value: RRsetValue | null, version: string) => {
    if (value === null) server.delete(key);
    else {
      server.set(key, {
        name: untrusted(name),
        type: "A",
        ttl: value.ttl,
        records: value.records,
        active: true,
        editable: true,
        inactive_reason: null,
        version,
        updated_at: "2026-12-14T10:00:00Z",
        updated_by: null,
        superseded_by: [],
        supersedes: [],
      });
    }
  };
  const newVersion = () => `v${String(++count)}`;
  /** A value that nobody had before: it says whose it is. */
  const newValue = (who: string): RRsetValue => ({
    ttl: 300,
    records: [untrusted(`${who}-${String(++count)}`)],
  });
  const keyOfName = (name: string) => draftKey({ name, type: "A" });

  for (const name of names) {
    if (!random.oneIn(3)) write(keyOfName(name), name, newValue("start"), newVersion());
  }
  /** The list as it was read last. */
  let screen = new Map(server);

  const { result } = renderHook(() => useDrafts());
  const now = () => result.current;
  const does = (step: string, run: () => void) => {
    steps.push(step);
    act(run);
  };

  /** What the person asked for last, while nobody else wrote over it. */
  const wanted = new Map<string, RRsetValue | null>();
  /** What the person gave up while it was being saved. */
  const abandoned = new Map<string, RRsetValue | null>();
  /** What the person asked for last is only what the list had, and not a value of their own. */
  const asItWas = new Set<string>();
  let pending: Answer | undefined;

  const start = (interfere: boolean, lost: "no" | "made" | "not made", refused = false) => {
    const sent = now().list;
    does(`save ${sent.map(draftKey).join()} ${lost} ${String(interfere)}`, () => {
      now().start(sent);
    });
    if (interfere) other(random.pick(sent));
    overwritten.clear();
    const conflicts = sent.flatMap((draft, index): Conflict[] => {
      const { name, type } = draft;
      const current = server.get(draftKey(draft)) ?? null;
      const { version } = toChange(draft);
      return (current?.version ?? null) === version ? [] : [{ index, name, type, current }];
    });
    const refusal = (status: number, code: string, more = {}) =>
      new ApiError({ type: "about:blank", title, status, code, ...more });
    const nothing = new ApiError(refusal(0, "no_answer").problem, { uncertain: true });
    if (refused) {
      pending = { sent, error: refusal(422, "invalid_zone") };
    } else if (conflicts.length > 0) {
      // There may be no room for all of them.
      const told = random.oneIn(4) ? conflicts.slice(0, 1) : conflicts;
      const error = refusal(412, "version_conflict", { conflicts: told });
      pending = { sent, error: lost === "no" ? error : nothing };
    } else if (lost === "not made") {
      pending = { sent, error: nothing };
    } else {
      const batch = newVersion();
      const changes: EditResult["changes"] = [];
      for (const { name, type, base, value } of sent) {
        const key = draftKey({ name, type });
        if (sameValue(valueOn(key), value)) continue;
        write(key, plain(name), value, batch);
        changes.push({
          item: "rrset",
          action: "changed",
          name,
          type,
          before: base,
          after: value,
          applied: true,
        });
      }
      const done: EditResult = {
        batch: changes.length === 0 ? null : batch,
        changes,
        problems: [],
        warnings: [],
        content_version: batch,
      };
      pending = lost === "no" ? { sent, result: done } : { sent, error: nothing };
    }
  };

  /** Keys that somebody else wrote since the save in progress was made. */
  const overwritten = new Set<string>();

  const answer = () => {
    if (pending === undefined) return;
    const got = pending;
    pending = undefined;
    if ("result" in got) {
      does("saved", () => {
        now().settle(got.sent, (draft) => setAfter(draft, got.result));
      });
    } else {
      does(`failed ${got.error instanceof ApiError ? got.error.code : ""}`, () => {
        now().fail(got.sent, got.error);
      });
      for (const key of got.sent.map(draftKey)) {
        // Refused for sure: what was undone has nothing to go back from.
        if (asItWas.has(key) && now().get(key) === undefined) wanted.delete(key);
      }
    }
    for (const draft of got.sent) {
      const key = draftKey(draft);
      const had = wanted.get(key);
      // It was saved as the person wants it, and then somebody else wrote over it: so it is.
      const saved = now().get(key) === undefined && had !== undefined;
      if (saved && overwritten.has(key) && sameValue(had, draft.value)) wanted.delete(key);
    }
    if (random.oneIn(2)) screen = new Map(server);
  };

  /** Somebody else writes. */
  const other = ({ name }: { name: AnyText }) => {
    const key = keyOfName(plain(name));
    steps.push(`other ${key}`);
    overwritten.add(key);
    const had = wanted.get(key);
    // It was saved, and then somebody else wrote over it: so it is.
    if (had !== undefined && sameValue(had, valueOn(key))) wanted.delete(key);
    const gone = server.has(key) && random.oneIn(4);
    write(key, plain(name), gone ? null : newValue("other"), newVersion());
  };

  const giveUp = (draft: Draft) => {
    const key = draftKey(draft);
    asItWas.add(key);
    if (now().saving && pending?.sent.some((sent) => draftKey(sent) === key)) {
      wanted.set(key, draft.base && { ttl: draft.base.ttl, records: draft.base.records });
      abandoned.set(key, draft.value);
    } else {
      // The person sees what the server has, and leaves it like that.
      wanted.delete(key);
      abandoned.delete(key);
    }
  };

  const step = () => {
    const name = random.pick(names);
    const key = keyOfName(name);
    const draft = now().get(key);
    const base = draft === undefined ? (screen.get(key) ?? null) : draft.base;
    const same = { name: untrusted(name), type: "A", base, value: base };
    // The form shows the conflict, and what comes out of it starts from what the server has.
    const conflict = openConflict(now().failure, same);
    const from = conflict === undefined ? base : conflict.current;
    switch (random.next(9)) {
      case 0:
      case 1:
      case 2: {
        const value = newValue("me");
        asItWas.delete(key);
        wanted.set(key, value);
        does(`edit ${key} ${value.records.map(plain).join()}`, () => {
          now().put({ ...same, base: from, value });
        });
        break;
      }
      case 3: {
        if (base === null) break;
        // The value that was there, typed again.
        const open =
          now().unsure.has(key) ||
          (conflict !== undefined && !sameValue(from, base)) ||
          pending?.sent.some((sent) => draftKey(sent) === key) === true;
        asItWas.add(key);
        if (open) {
          wanted.set(key, { ttl: base.ttl, records: base.records });
          if (draft !== undefined && !isBack(draft)) abandoned.set(key, draft.value);
          // The list may already have what was given up, and now the person wants it.
          if (sameValue(abandoned.get(key) ?? null, base)) abandoned.delete(key);
        } else {
          // It is what the server has, as far as anybody knows.
          wanted.delete(key);
          abandoned.delete(key);
        }
        does(`type again ${key}`, () => {
          now().put({ ...same, base: from });
        });
        break;
      }
      case 4:
        if (base === null) break;
        wanted.set(key, null);
        asItWas.delete(key);
        does(`delete ${key}`, () => {
          now().put({ ...same, value: null });
        });
        // The list is old, and the last save already deleted it.
        if (now().get(key) === undefined && server.get(key)?.version !== base.version) {
          wanted.delete(key);
        }
        break;
      case 5:
        if (draft === undefined) break;
        giveUp(draft);
        does(`undo ${key}`, () => {
          now().remove(key);
        });
        break;
      case 6:
        if (random.oneIn(2)) break;
        now().list.forEach(giveUp);
        does("discard", () => {
          now().clear();
        });
        break;
      case 7:
        if (pending !== undefined) answer();
        else if (now().list.some((d) => openConflict(now().failure, d) !== undefined)) resolve();
        else if (now().list.length > 0) {
          start(random.oneIn(4), random.pick(["no", "no", "made", "not made"]), random.oneIn(8));
        }
        break;
      case 8:
        if (random.oneIn(3)) other({ name });
        else if (pending === undefined) screen = new Map(server);
        break;
    }
  };

  /** The decision about each conflict: the value of the person. */
  const resolve = () => {
    for (const draft of now().list) {
      const conflict = openConflict(now().failure, draft);
      if (conflict === undefined) continue;
      does(`use mine ${draftKey(draft)}`, () => {
        now().put({ ...draft, base: conflict.current });
      });
      // It is what the server already had: there is nothing to save.
      if (now().get(draftKey(draft)) === undefined) wanted.delete(draftKey(draft));
    }
  };

  return {
    steps,
    step,
    /** Saves until nothing is pending, with nobody else around. */
    finish: () => {
      answer();
      for (let i = 0; now().list.length > 0; i++) {
        if (i > 10) throw new Error("it never ends");
        resolve();
        if (now().list.length > 0) {
          start(false, "no");
          answer();
        }
      }
      expect([now().undone, now().saving]).toEqual([0, false]);
    },
    check: () => {
      for (const [key, value] of wanted) {
        expect({ key, value: plainOf(valueOn(key)) }).toEqual({ key, value: plainOf(value) });
      }
      for (const [key, value] of abandoned) {
        if (value === null || wanted.has(key)) continue;
        expect({ key, value: plainOf(valueOn(key)) }).not.toEqual({ key, value: plainOf(value) });
      }
      return wanted.size + abandoned.size;
    },
  };
}

const plainOf = (value: RRsetValue | null) => value && { ttl: value.ttl, records: value.records };

it("ends with what the person asked for last, whenever the answers come", () => {
  let checked = 0;
  for (let seed = 1; seed <= 1500; seed++) {
    const someone = person(seed);
    try {
      for (let i = 0; i < 30; i++) someone.step();
      someone.finish();
      checked += someone.check();
    } catch (error) {
      throw new Error(`seed ${String(seed)}: ${someone.steps.join("; ")}`, { cause: error });
    }
    cleanup();
  }
  // They did something: most of the sets have something to compare.
  expect(checked).toBeGreaterThan(1500);
});

it("knows a change that goes back", () => {
  const value = { ttl: 300, records: [untrusted("x")] };
  const draft = { name: untrusted("a"), type: "A", base: null, value };
  expect([isBack(draft), isBack({ ...draft, value: null })]).toEqual([false, true]);
});
