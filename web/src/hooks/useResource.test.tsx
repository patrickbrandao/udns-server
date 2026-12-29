import { act, renderHook } from "@testing-library/react";
import { expect, it } from "vitest";
import { SessionContext, type SessionValue } from "../session/context";
import { moment } from "./moment";
import { useResource } from "./useResource";

const nobody: SessionValue = {
  account: null,
  error: undefined,
  epoch: 0,
  expired: false,
  refusals: 0,
  reauthenticatedUntil: null,
  isRecentlyReauthenticated: () => false,
  markReauthenticated: () => undefined,
  clearReauthenticated: () => undefined,
  setAccount: () => undefined,
  update: () => undefined,
  refresh: () => undefined,
  retry: () => undefined,
};

/** Something read from the server, with each answer in the hands of the test. */
function read() {
  const asked: {
    key: string;
    answer: (data: string) => Promise<void>;
    fail: () => Promise<void>;
  }[] = [];
  const { result, rerender } = renderHook(
    ({ key, turn }) =>
      useResource(
        key,
        () =>
          new Promise<string>((resolve, reject) => {
            asked.push({
              key,
              answer: (data) =>
                act(async () => {
                  resolve(data);
                  await Promise.resolve();
                }),
              fail: () =>
                act(async () => {
                  reject(new Error("no"));
                  await Promise.resolve();
                }),
            });
          }),
        turn,
      ),
    {
      initialProps: { key: "a", turn: 0 },
      wrapper: ({ children }) => <SessionContext value={nobody}>{children}</SessionContext>,
    },
  );
  const last = () => {
    const found = asked.at(-1);
    if (found === undefined) throw new Error("nothing was asked");
    return found;
  };
  return { now: () => result.current, rerender, asked, last };
}

it("does not put a reading from before a change over what the change returned", async () => {
  const { now, last } = read();
  await last().answer("old");
  act(() => {
    now().reload();
  });
  expect(now().loading).toBe(true);
  const { replace } = now();
  act(() => {
    replace("saved");
  });
  expect([now().data, now().loading]).toEqual(["saved", false]);
  await last().answer("old");
  expect([now().data, now().loading]).toEqual(["saved", false]);
  // The next one is newer.
  act(() => {
    now().reload();
  });
  await last().answer("newer");
  expect(now().data).toBe("newer");
});

it("knows what to replace also when it was read again since the change began", async () => {
  const { now, last } = read();
  await last().answer("old");
  const { replace } = now();
  act(() => {
    now().reload();
  });
  await last().answer("read meanwhile");
  act(() => {
    replace("saved");
  });
  expect([now().data, now().loading]).toEqual(["saved", false]);
});

it("does not show what was saved of one thing in the place of another", async () => {
  const { now, last, rerender } = read();
  await last().answer("a");
  const { replace } = now();
  rerender({ key: "b", turn: 0 });
  act(() => {
    replace("a saved");
  });
  expect([now().data, now().loading]).toEqual([undefined, true]);
  await last().answer("b");
  expect(now().data).toBe("b");
});

it("gives up a reading that may be from before a change without an answer", async () => {
  const { now, last } = read();
  await last().answer("old");
  act(() => {
    now().reload();
  });
  act(() => {
    now().drop();
  });
  expect([now().data, now().loading]).toEqual(["old", false]);
  await last().answer("late");
  expect(now().data).toBe("old");
});

it("reads again in another turn, and says when the reading of the data began", async () => {
  const { now, last, rerender, asked } = read();
  expect(now().at).toBe(0);
  await last().answer("first");
  const { at } = now();
  expect(at).toBeGreaterThan(0);
  const between = moment();
  rerender({ key: "a", turn: 1 });
  expect(asked).toHaveLength(2);
  expect([now().data, now().loading, now().at]).toEqual(["first", true, at]);
  await last().fail();
  // What is on the page is still of the first one.
  expect([now().data, now().at]).toEqual(["first", at]);
  expect(now().error).toBeDefined();
  act(() => {
    now().reload();
  });
  await last().answer("second");
  expect(now().at).toBeGreaterThan(between);
});
