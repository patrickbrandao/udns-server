import { act, renderHook } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { EditResult, RRset, RRsetValue } from "../../api/types";
import { moment } from "../../hooks/moment";
import { plain, untrusted } from "../../untrusted";
import {
  draftKey,
  isBack,
  isThere,
  rebaseDraft,
  setAfter,
  toChange,
  useDrafts,
  type Draft,
} from "./drafts";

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

  it("preserves UTF-8 and spaced comments without bidi isolation marks (M07)", () => {
    const base: RRset = {
      ...set("utf8", 300),
      comment: untrusted("Primary web — produção "),
    };
    const unchanged: Draft = {
      name: base.name,
      type: "A",
      base,
      value: { ttl: base.ttl, records: base.records },
      meta: { comment: "Primary web — produção " },
    };
    expect(isBack(unchanged)).toBe(true);

    const changed: Draft = {
      ...unchanged,
      meta: { comment: "Primary web — homologação" },
    };
    expect(isBack(changed)).toBe(false);
  });

  it("preserves F10/F11 metadata across concurrent settle, undo during sending, isThere, and 412 rebase (M08)", () => {
    const base: RRset = {
      ...set("meta", 300),
      disabled: false,
      comment: untrusted("initial"),
      expires_at: "2027-01-01T00:00:00Z",
      weights: [10],
    };

    // 1. isThere must not treat a record as already saved if metadata differs.
    const metaOnlyDraft: Draft = {
      name: base.name,
      type: "A",
      base,
      value: { ttl: base.ttl, records: base.records },
      meta: { disabled: true, comment: "paused", expires_at: null, weights: null },
    };
    expect(isThere(base, metaOnlyDraft)).toBe(false);
    expect(
      isThere(
        {
          ...set("meta", 300),
          disabled: true,
          comment: untrusted("paused"),
          expires_at: null,
        },
        metaOnlyDraft,
      ),
    ).toBe(true);

    // 2. Concurrent metadata edit while a save is in flight must survive settle().
    const { result } = renderHook(() => useDrafts());
    const sent: Draft = {
      name: base.name,
      type: "A",
      base,
      value: { ttl: base.ttl, records: base.records },
      meta: { comment: "first save" },
    };
    const concurrentEdit: Draft = {
      ...sent,
      meta: { comment: "second concurrent edit", disabled: true },
    };
    const afterFirst: RRset = {
      ...base,
      version: "v2",
      comment: untrusted("first save"),
    };
    act(() => {
      result.current.put(sent);
      result.current.start([sent]);
      result.current.put(concurrentEdit);
      result.current.settle([sent], () => afterFirst);
    });
    expect(result.current.list).toHaveLength(1);
    expect(result.current.list[0]?.base?.version).toBe("v2");
    expect(result.current.list[0]?.meta).toEqual({
      comment: "second concurrent edit",
      disabled: true,
    });

    // 3. Undo during sending on a metadata-only change must revert metadata on settle().
    const { result: undoRes } = renderHook(() => useDrafts());
    const disableDraft: Draft = {
      name: base.name,
      type: "A",
      base,
      value: { ttl: base.ttl, records: base.records },
      meta: { disabled: true },
    };
    const afterDisabled: RRset = { ...base, version: "v3", disabled: true };
    act(() => {
      undoRes.current.put(disableDraft);
      undoRes.current.start([disableDraft]);
      undoRes.current.remove(draftKey(disableDraft));
      undoRes.current.settle([disableDraft], () => afterDisabled);
    });
    expect(undoRes.current.list).toHaveLength(1);
    expect(undoRes.current.list[0]?.base?.version).toBe("v3");
    expect(undoRes.current.list[0]?.meta).toEqual({ disabled: false });

    // 4. rebaseDraft onto 412 conflict preserves effective metadata intent (including clearing fields).
    const conflictCurrent: RRset = {
      ...base,
      version: "v9",
      disabled: true,
      comment: untrusted("other user"),
      expires_at: "2028-01-01T00:00:00Z",
    };
    const rebased = rebaseDraft(metaOnlyDraft, conflictCurrent);
    expect(rebased.base?.version).toBe("v9");
    expect(rebased.meta).toEqual({
      comment: "paused",
      expires_at: null,
      weights: null,
    });
  });

  it("preserves weights on rebaseDraft when records differ and compares (record, weight) pairs in isThere (D2-01)", () => {
    const baseWeighted: RRset = {
      ...set("wrr", 300),
      ...value(300, "192.0.2.1", "192.0.2.2"),
      weights: [90, 10],
    };

    // 1. rebaseDraft on 412 where conflict.current.weights matches [90, 10] numerically but records differ
    // (different IP, reordered IPs, or different length) MUST preserve meta.weights so backend runs AlignWeights.
    const replacedIpDraft: Draft = {
      name: baseWeighted.name,
      type: "A",
      base: baseWeighted,
      value: value(300, "192.0.2.9", "192.0.2.2"),
      meta: { weights: [90, 10] },
    };
    const conflictDifferentRecord: RRset = {
      ...baseWeighted,
      version: "v2",
      ...value(300, "192.0.2.1", "192.0.2.3"),
      weights: [90, 10],
    };
    const rebasedDiff = rebaseDraft(replacedIpDraft, conflictDifferentRecord);
    expect(rebasedDiff.meta).toEqual({ weights: [90, 10] });
    expect(toChange(rebasedDiff)).toMatchObject({
      op: "put",
      records: ["192.0.2.9", "192.0.2.2"],
      weights: [90, 10],
    });

    const conflictReordered: RRset = {
      ...baseWeighted,
      version: "v3",
      ...value(300, "192.0.2.2", "192.0.2.9"),
      weights: [90, 10],
    };
    expect(rebaseDraft(replacedIpDraft, conflictReordered).meta).toEqual({ weights: [90, 10] });

    // Even when the original draft had no explicit meta.weights (e.g. TTL-only edit inheriting base.weights),
    // rebasing onto a conflict with different records still emits meta.weights.
    const ttlOnlyDraft: Draft = {
      name: baseWeighted.name,
      type: "A",
      base: baseWeighted,
      value: value(600, "192.0.2.1", "192.0.2.2"),
    };
    expect(rebaseDraft(ttlOnlyDraft, conflictDifferentRecord).meta).toEqual({ weights: [90, 10] });

    // When conflict.current has identical records (same order) and identical weights, weights is omitted.
    const conflictSameRecords: RRset = {
      ...baseWeighted,
      version: "v4",
      ttl: 900,
    };
    expect(rebaseDraft(ttlOnlyDraft, conflictSameRecords).meta).toBeUndefined();

    // 2. isThere distinguishes [A, B]/[90, 10] from [B, A]/[90, 10] and matches [A, B]/[90, 10] with [B, A]/[10, 90].
    const currentAB: RRset = {
      ...baseWeighted,
      ...value(300, "192.0.2.1", "192.0.2.2"),
      weights: [90, 10],
    };
    const draftBA_90_10: Draft = {
      name: baseWeighted.name,
      type: "A",
      base: null,
      value: value(300, "192.0.2.2", "192.0.2.1"),
      meta: { weights: [90, 10] },
    };
    const draftBA_10_90: Draft = {
      name: baseWeighted.name,
      type: "A",
      base: null,
      value: value(300, "192.0.2.2", "192.0.2.1"),
      meta: { weights: [10, 90] },
    };
    expect(isThere(currentAB, draftBA_90_10)).toBe(false);
    expect(isThere(currentAB, draftBA_10_90)).toBe(true);

    // Also when weights come from draft.base instead of draft.meta.
    const inheritedMismatch: Draft = {
      name: baseWeighted.name,
      type: "A",
      base: { ...baseWeighted, ...value(300, "192.0.2.2", "192.0.2.1"), weights: [90, 10] },
      value: value(300, "192.0.2.2", "192.0.2.1"),
    };
    const inheritedMatch: Draft = {
      name: baseWeighted.name,
      type: "A",
      base: { ...baseWeighted, ...value(300, "192.0.2.2", "192.0.2.1"), weights: [10, 90] },
      value: value(300, "192.0.2.2", "192.0.2.1"),
    };
    expect(isThere(currentAB, inheritedMismatch)).toBe(false);
    expect(isThere(currentAB, inheritedMatch)).toBe(true);

    // Weighted vs unweighted must never match, nor matching weights with a different metadata field.
    expect(isThere(currentAB, draft("A", value(300, "192.0.2.1", "192.0.2.2")))).toBe(false);
    expect(isThere(value(300, "192.0.2.1", "192.0.2.2"), draftBA_10_90)).toBe(false);
    expect(
      isThere(currentAB, {
        ...draftBA_10_90,
        meta: { weights: [10, 90], comment: "different" },
      }),
    ).toBe(false);
  });

  it("realigns A and AAAA weights to canonical server order in setAfter and across concurrent settle/rebase (D3-01)", () => {
    const resultFor = (
      name: string,
      type: string,
      records: string[],
      batch = "v2",
    ): EditResult => ({
      batch,
      changes: [
        {
          item: "rrset",
          action: "changed",
          name: untrusted(name),
          type,
          before: null,
          after: value(300, ...records),
          applied: true,
        },
      ],
      problems: [],
      warnings: [],
      content_version: batch,
    });

    // (a) IPv4: submitted ["192.0.2.9", "192.0.2.2"] with [90, 10], server returns canonical ["192.0.2.2", "192.0.2.9"].
    const v4Draft: Draft = {
      name: untrusted("wrr"),
      type: "A",
      base: null,
      value: value(300, "192.0.2.9", "192.0.2.2"),
      meta: { weights: [90, 10] },
    };
    const v4After = setAfter(v4Draft, resultFor("wrr", "A", ["192.0.2.2", "192.0.2.9"]));
    expect(v4After?.records).toEqual([untrusted("192.0.2.2"), untrusted("192.0.2.9")]);
    expect(v4After?.weights).toEqual([10, 90]);

    // Multi-record numeric IPv4 byte order (192.0.2.2 < 192.0.2.9 < 192.0.2.10).
    const v4Multi: Draft = {
      name: untrusted("wrr3"),
      type: "A",
      base: null,
      value: value(300, "192.0.2.10", "192.0.2.2", "192.0.2.9"),
      meta: { weights: [50, 20, 30] },
    };
    expect(
      setAfter(v4Multi, resultFor("wrr3", "A", ["192.0.2.2", "192.0.2.9", "192.0.2.10"]))?.weights,
    ).toEqual([20, 30, 50]);

    // (b) IPv6: abbreviated vs expanded forms ("2001:db8::2", "2001:0db8::1") -> server returns RFC 5952 order.
    const v6Draft: Draft = {
      name: untrusted("wrr6"),
      type: "AAAA",
      base: null,
      value: value(300, "2001:db8::2", "2001:0db8::1"),
      meta: { weights: [80, 20] },
    };
    const v6After = setAfter(v6Draft, resultFor("wrr6", "AAAA", ["2001:db8::1", "2001:db8::2"]));
    expect(v6After?.records).toEqual([untrusted("2001:db8::1"), untrusted("2001:db8::2")]);
    expect(v6After?.weights).toEqual([20, 80]);

    // isThere also matches expanded vs abbreviated IPv6 with aligned weights.
    expect(isThere(v6After, v6Draft)).toBe(true);
    expect(isThere(v6After, { ...v6Draft, meta: { weights: [20, 80] } })).toBe(false);

    // RFC 3597 generic RDATA for A also aligns against canonical IPv4 returned by server.
    const genericDraft: Draft = {
      name: untrusted("gen"),
      type: "A",
      base: null,
      value: value(300, "\\# 4 c0000209", "\\# 4 c0000202"),
      meta: { weights: [75, 25] },
    };
    expect(
      setAfter(genericDraft, resultFor("gen", "A", ["192.0.2.2", "192.0.2.9"]))?.weights,
    ).toEqual([25, 75]);

    // Fallback: preserves 1-to-1 multiplicity on repeated keys and falls back cleanly on unknown records.
    const fallbackDup: Draft = {
      name: untrusted("dup"),
      type: "A",
      base: null,
      value: value(300, "b", "a", "b"),
      meta: { weights: [1, 2, 3] },
    };
    expect(setAfter(fallbackDup, resultFor("dup", "A", ["a", "b", "b"]))?.weights).toEqual([
      2, 1, 3,
    ]);
    const unmatched: Draft = {
      name: untrusted("unm"),
      type: "A",
      base: null,
      value: value(300, "192.0.2.9", "192.0.2.2"),
      meta: { weights: [90, 10] },
    };
    expect(
      setAfter(unmatched, resultFor("unm", "A", ["192.0.2.2", "192.0.2.99"]))?.weights,
    ).toEqual([90, 10]);

    // (c) settle + rebase with concurrent edit during save MUST NOT discard or invert the 2nd draft.
    const initial: RRset = {
      ...set("wrr", 300),
      ...value(300, "192.0.2.1", "192.0.2.2"),
      weights: [50, 50],
    };
    const draft1: Draft = {
      name: initial.name,
      type: "A",
      base: initial,
      value: value(300, "192.0.2.9", "192.0.2.2"),
      meta: { weights: [90, 10] }, // intends .9=90, .2=10
    };
    const draft2Opposite: Draft = {
      name: initial.name,
      type: "A",
      base: initial,
      value: value(300, "192.0.2.2", "192.0.2.9"),
      meta: { weights: [90, 10] }, // intends .2=90, .9=10 (opposite of draft1!)
    };
    const res1 = resultFor("wrr", "A", ["192.0.2.2", "192.0.2.9"], "v2");

    const { result } = renderHook(() => useDrafts());
    act(() => {
      result.current.put(draft1);
      result.current.start([draft1]);
      result.current.put(draft2Opposite);
      result.current.settle([draft1], (d) => setAfter(d, res1));
    });
    // Without canonical weight realignment in setAfter, base would wrongly have weights [90, 10],
    // causing isBack(next) to silently drop draft2Opposite!
    expect(result.current.list).toHaveLength(1);
    expect(result.current.list[0]?.base?.version).toBe("v2");
    expect(result.current.list[0]?.base?.weights).toEqual([10, 90]);
    expect(result.current.list[0]?.value).toEqual(value(300, "192.0.2.2", "192.0.2.9"));
    expect(result.current.list[0]?.meta).toEqual({ weights: [90, 10] });

    // Concurrent TTL-only edit over draft1 keeps [90, 10] aligned with draft2's ["192.0.2.9", "192.0.2.2"].
    const { result: ttlRes } = renderHook(() => useDrafts());
    const draft2Ttl: Draft = {
      ...draft1,
      value: value(600, "192.0.2.9", "192.0.2.2"),
    };
    act(() => {
      ttlRes.current.put(draft1);
      ttlRes.current.start([draft1]);
      ttlRes.current.put(draft2Ttl);
      ttlRes.current.settle([draft1], (d) => setAfter(d, res1));
    });
    expect(ttlRes.current.list).toHaveLength(1);
    const pendingTtl = ttlRes.current.list[0];
    if (pendingTtl === undefined) throw new Error("missing pending draft");
    expect(pendingTtl.base?.weights).toEqual([10, 90]);
    expect(pendingTtl.meta).toEqual({ weights: [90, 10] });
    expect(toChange(pendingTtl)).toMatchObject({
      op: "put",
      ttl: 600,
      records: ["192.0.2.9", "192.0.2.2"],
      weights: [90, 10],
    });
  });
});
