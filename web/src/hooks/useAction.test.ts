import { act, renderHook } from "@testing-library/react";
import { expect, it } from "vitest";
import { useAction } from "./useAction";
import { ApiError } from "../api/client";
import { untrusted } from "../untrusted";

const title = untrusted("No.");
const refused = new ApiError({ type: "about:blank", title, status: 403, code: "forbidden" });
const lost = new ApiError(refused.problem, { uncertain: true });

it("remembers an attempt without an answer until something tells what became of it", async () => {
  const { result } = renderHook(() =>
    useAction((error?: Error) => (error === undefined ? Promise.resolve() : Promise.reject(error))),
  );
  const run = (error?: Error) =>
    act(async () => {
      result.current.run(error);
      await Promise.resolve();
    });
  const now = () => ({ error: result.current.error, unsure: result.current.unsure });

  await run(refused);
  expect(now()).toEqual({ error: refused, unsure: false });
  await run(lost);
  expect(now()).toEqual({ error: lost, unsure: true });
  await run(refused);
  expect(now()).toEqual({ error: refused, unsure: true });
  act(() => {
    result.current.clear();
  });
  expect(now()).toEqual({ error: undefined, unsure: true });

  // It worked: a later one that is refused is about something else.
  await run();
  await run(refused);
  expect(now()).toEqual({ error: refused, unsure: false });

  await run(lost);
  act(() => {
    result.current.settle();
  });
  expect(now()).toEqual({ error: undefined, unsure: false });
});
