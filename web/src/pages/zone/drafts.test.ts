import { act, renderHook } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { EditResult, RRset, RRsetValue } from "../../api/types";
import { moment } from "../../hooks/moment";
import { plain, untrusted } from "../../untrusted";
import { draftKey, isThere, setAfter, useDrafts, type Draft } from "./drafts";

const value = (ttl: number, ...records: string[]) => ({ ttl, records: records.map(untrusted) });
const draft = (type: string, wanted: Draft["value"], base: RRset | null = null): Draft => ({
  name: untrusted("www"),
  type,
  base,
  value: wanted,
});

it.each([
  ["the same", "A", value(300, "192.0.2.1"), value(300, "192.0.2.1"), true],
  ["another order", "A", value(300, "x", "y", "z"), value(300, "z", "x", "y"), true],
  ["another TTL", "A", value(600, "192.0.2.1"), value(300, "192.0.2.1"), false],
  ["another record", "A", value(300, "192.0.2.2"), value(300, "192.0.2.1"), false],
  ["one record more", "A", value(300, "x", "y"), value(300, "x"), false],
  ["another serial", "SOA", value(300, "m r 9 2 3 4 5"), value(300, "m r 1 2 3 4 5"), true],
  ["another refresh", "SOA", value(300, "m r 1 9 3 4 5"), value(300, "m r 1 2 3 4 5"), false],
  ["the third part of another type", "TXT", value(300, "a b c"), value(300, "a b d"), false],
  ["nothing, as asked", "A", null, null, true],
  ["nothing, instead of a value", "A", null, value(300, "x"), false],
  ["a value that was to be deleted", "A", value(300, "x"), null, false],
])("knows whether the server has the value of a change: %s", (_, type, current, wanted, there) => {
  expect(isThere(current, draft(type, wanted))).toBe(there);
});

it("forgets what was known of changes that are not pending anymore", () => {
  const { result } = renderHook(() => useDrafts());
  const [a, b] = [draft("A", value(300, "x")), draft("AAAA", value(300, "y"))];
  const now = () => result.current;
  const error = new Error("x");
  const fail = () => {
    act(() => {
      now().put(a, b);
    });
    const { list } = now();
    act(() => {
      now().start(list);
    });
    act(() => {
      now().fail(list, error);
    });
  };
  fail();
  act(() => {
    now().put({ ...a, value: value(600, "x") });
  });
  expect([...now().unsure]).toEqual([draftKey(a), draftKey(b)]);
  expect(now().failure).toEqual({ error, sent: [a, b], unsure: false, there: 0 });
  act(() => {
    now().remove(draftKey(b));
  });
  expect([...now().unsure]).toEqual([draftKey(a)]);

  // Undone one by one, or all at once: the next change starts from nothing.
  act(() => {
    now().remove(draftKey(a));
  });
  act(() => {
    now().put(a);
  });
  expect([now().list.length, now().unsure.size, now().failure]).toEqual([1, 0, undefined]);
  fail();
  act(() => {
    now().clear();
  });
  expect([now().list.length, now().unsure.size, now().failure]).toEqual([0, 0, undefined]);
});

describe("a save that ends", () => {
  const set = (type: string, version: string, ttl: number): RRset => ({
    name: untrusted("www"),
    type,
    ...value(ttl, "x"),
    active: true,
    editable: true,
    inactive_reason: null,
    version,
    updated_at: "2026-12-14T10:00:00Z",
    updated_by: null,
    superseded_by: [],
    supersedes: [],
  });
  const edit = (base: RRset | null, next: RRsetValue | null, type = "A"): Draft => ({
    ...draft(type, next),
    base,
  });
  /** Sends the first changes, makes the others meanwhile, and ends the save. */
  const during = (sent: Draft[], now: RRset | null, meanwhile: Draft[]) => {
    const { result } = renderHook(() => useDrafts());
    act(() => {
      result.current.put(...sent);
    });
    const list = result.current.list;
    act(() => {
      result.current.start(list);
    });
    act(() => {
      result.current.put(...meanwhile);
    });
    act(() => {
      result.current.settle(list, () => now);
    });
    return result;
  };
  const before = set("A", "1", 300);
  const after = set("A", "2", 600);

  it("leaves what was added meanwhile", () => {
    const added = edit(set("AAAA", "1", 300), null, "AAAA");
    const result = during([edit(before, value(600, "x"))], after, [added]);
    expect(result.current.list).toEqual([added]);
  });

  it("gives another value of the same set what was saved to start from", () => {
    const again = edit(before, value(900, "x"));
    const result = during([edit(before, value(600, "x"))], after, [again]);
    expect(result.current.list).toEqual([{ ...again, base: after }]);
    // Also when it starts later, from a list that was not read again yet.
    act(() => {
      result.current.clear();
    });
    const late = during([edit(before, value(600, "x"))], after, []);
    expect(late.current.list).toEqual([]);
    act(() => {
      late.current.put(again);
    });
    expect(late.current.list).toEqual([{ ...again, base: after }]);
  });

  it("goes back to the value of a list that was older than what was sent", () => {
    const back = edit(set("A", "0", 100), value(100, "x"));
    const result = during([edit(before, value(600, "x"))], after, [back]);
    expect(result.current.list).toEqual([{ ...back, base: after }]);
  });

  it("drops what is the same as what was saved", () => {
    const back = during([edit(before, null)], null, [edit(before, null)]);
    expect(back.current.list).toEqual([]);
  });

  it("creates again a set that was deleted, and changes one that was created", () => {
    const created = edit(before, value(900, "x"));
    expect(during([edit(before, null)], null, [created]).current.list[0]?.base).toBeNull();
    const changed = edit(null, value(900, "x"));
    const result = during([edit(null, value(600, "x"))], after, [changed]);
    expect(result.current.list[0]?.base).toBe(after);
  });

  it("knows each set after it", () => {
    const result: EditResult = {
      batch: "9",
      changes: [
        {
          item: "rrset",
          action: "changed",
          name: untrusted("www"),
          type: "A",
          before: value(300, "x"),
          after: value(600, "X"),
          applied: true,
        },
      ],
      problems: [],
      warnings: [],
      content_version: "9",
    };
    expect(setAfter(edit(before, value(600, "x")), result)).toMatchObject({
      version: "9",
      ...value(600, "X"),
    });
    expect(setAfter(edit(null, value(600, "x")), result)).toMatchObject({
      version: "9",
      active: true,
    });
    expect(setAfter(edit(before, null), result)).toBeNull();
    // It had already this value, so nothing changed.
    const same = edit(set("MX", "1", 300), value(300, "x"), "MX");
    expect(setAfter(same, result)).toBe(same.base);
  });
});

describe("a list that was read before a save", () => {
  const set = (name: string, ttl = 300): RRset => ({
    ...value(ttl, "192.0.2.1"),
    name: untrusted(name),
    type: "A",
    active: true,
    editable: true,
    inactive_reason: null,
    version: "1",
    updated_at: "2026-12-14T10:00:00Z",
    updated_by: null,
    superseded_by: [],
    supersedes: [],
  });
  /** A save that changes `b`, deletes `c` and makes `@`, `bb` and `z`. */
  const saved = () => {
    const before = moment();
    const { result } = renderHook(() => useDrafts());
    const change = (name: string, base: RRset | null, wanted: Draft["value"]) => ({
      name: untrusted(name),
      type: "A",
      base,
      value: wanted,
    });
    const sent = [
      change("b", set("b"), value(600, "192.0.2.1")),
      change("c", set("c"), null),
      ...["@", "bb", "z"].map((name) => change(name, null, value(600, "192.0.2.1"))),
    ];
    act(() => {
      result.current.settle(sent, ({ name, value: wanted }) =>
        wanted === null ? null : { ...set(plain(name)), ...wanted },
      );
    });
    const shown = (list: RRset[], at: number, shows = true, whole = true) =>
      result.current
        .current(list, at, () => shows, whole)
        .map((s) => `${plain(s.name)} ${String(s.ttl)}`);
    return { before, shown };
  };
  const list = [set("a"), set("b"), set("c"), set("d")];

  it("has what was saved, each set in its place", () => {
    const { before, shown } = saved();
    expect(shown(list, before)).toEqual(["@ 600", "a 300", "b 600", "bb 600", "d 300", "z 600"]);
  });

  it("does not have what the filter leaves out, nor what comes after its last page", () => {
    const { before, shown } = saved();
    expect(shown(list, before, false)).toEqual(["a 300", "b 600", "d 300"]);
    expect(shown(list, before, true, false)).toEqual([
      "@ 600",
      "a 300",
      "b 600",
      "bb 600",
      "d 300",
    ]);
  });

  it("stays as it is when it was read after the save", () => {
    const { shown } = saved();
    expect(shown(list, moment())).toEqual(["a 300", "b 300", "c 300", "d 300"]);
  });

  it("ignores late settle and fail answers after reset increments the epoch", () => {
    const before = moment();
    const { result } = renderHook(() => useDrafts());
    const draft: Draft = {
      name: untrusted("leaked"),
      type: "A",
      base: null,
      value: value(300, "192.0.2.200"),
    };
    act(() => {
      result.current.put(draft);
    });
    let firstEpoch: number | null = null;
    let duplicateEpoch: number | null = null;
    act(() => {
      firstEpoch = result.current.start([draft]);
      duplicateEpoch = result.current.start([draft]);
    });
    expect(firstEpoch).toBe(0);
    expect(duplicateEpoch).toBeNull();
    expect(result.current.saving).toBe(true);
    expect(result.current.isCurrent(0)).toBe(true);

    act(() => {
      result.current.reset();
    });
    expect(result.current.saving).toBe(false);
    expect(result.current.list).toEqual([]);
    expect(result.current.isCurrent(0)).toBe(false);

    // Late settle and fail from epoch 0 are completely ignored.
    act(() => {
      result.current.settle([draft], () => set("leaked", 300), 0);
      result.current.fail([draft], new Error("late failure"), 0);
    });
    expect(result.current.saves).toBe(0);
    expect(result.current.failure).toBeUndefined();
    expect(result.current.current(list, before, () => true, true)).toEqual(list);

    // A new save in the new epoch works normally.
    const nextDraft: Draft = {
      name: untrusted("fresh"),
      type: "A",
      base: null,
      value: value(300, "192.0.2.201"),
    };
    let nextEpoch: number | null = null;
    act(() => {
      result.current.put(nextDraft);
      nextEpoch = result.current.start([nextDraft]);
    });
    expect(nextEpoch).toBe(1);
    expect(result.current.isCurrent(1)).toBe(true);
  });
});
