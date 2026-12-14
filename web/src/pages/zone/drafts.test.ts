import { act, renderHook } from "@testing-library/react";
import { expect, it } from "vitest";
import type { RRset } from "../../api/types";
import { untrusted } from "../../untrusted";
import { draftKey, isThere, useDrafts, type Draft } from "./drafts";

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
  const failed = { error: new Error("x"), keys: [draftKey(a)], unsure: false, there: 0 };
  const fail = () => {
    act(() => {
      now().put(a, b);
    });
    act(() => {
      now().setUnsure([draftKey(a), draftKey(b)]);
      now().setFailure(failed);
    });
  };
  fail();
  act(() => {
    now().put({ ...a, value: value(600, "x") });
  });
  expect([...now().unsure]).toEqual([draftKey(a), draftKey(b)]);
  expect(now().failure).toBe(failed);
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
