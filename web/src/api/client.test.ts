import { describe, expect, it, vi } from "vitest";
import { api, ApiError, errorMessage, setUnauthorizedListener } from "./client";
import * as transportModule from "./transport";

const signal = new AbortController().signal;

/** The error of a request answered like this. */
async function failure(status: number, body: string, type = "application/problem+json") {
  vi.spyOn(transportModule, "transport").mockImplementation(() =>
    Promise.resolve(new Response(body, { status, headers: { "Content-Type": type } })),
  );
  const error = await api.me(signal).then(
    () => undefined,
    (reason: unknown) => reason,
  );
  if (!(error instanceof ApiError)) throw new Error("not an error of the API");
  return error;
}

const set = {
  name: "www",
  type: "A",
  ttl: 300,
  records: ["192.0.2.1"],
  active: true,
  version: "7",
  updated_at: "2026-12-13T10:00:00Z",
  updated_by: "admin",
  superseded_by: [],
  supersedes: [],
};

describe("an answer that is an error", () => {
  it("has the status of the answer, and not the one of its body", async () => {
    const listener = vi.fn();
    setUnauthorizedListener(listener);
    const body = { title: "Ended", status: 200, code: "session_required" };
    expect((await failure(401, JSON.stringify(body))).status).toBe(401);
    expect(listener).toHaveBeenCalledTimes(1);
    const other = { ...body, status: 401 };
    expect((await failure(500, JSON.stringify(other))).status).toBe(500);
    expect(listener).toHaveBeenCalledTimes(1);
    setUnauthorizedListener(undefined);
  });

  it("keeps only what has the right types", async () => {
    const conflict = { index: 0, name: "www", type: "A", current: set };
    const error = await failure(
      412,
      JSON.stringify({
        type: 1,
        title: "Changed",
        detail: ["x"],
        code: { x: 1 },
        errors: [
          { index: 0, field: "ttl", detail: "Too long." },
          { index: "0", field: 3, detail: "Of the whole." },
          { index: 1, field: "ttl" },
          null,
          "text",
        ],
        conflicts: [
          conflict,
          { ...conflict, current: null },
          { ...conflict, index: "1" },
          { ...conflict, current: { ...set, records: "192.0.2.1" } },
          { ...conflict, current: { ...set, ttl: "300" } },
          { ...conflict, current: undefined },
          7,
        ],
      }),
    );
    expect(error.problem).toEqual({
      type: "about:blank",
      title: "Changed",
      status: 412,
      code: "unknown",
      errors: [
        { index: 0, field: "ttl", detail: "Too long." },
        { index: null, field: null, detail: "Of the whole." },
      ],
      conflicts: [conflict, { ...conflict, current: null }],
    });
    expect(errorMessage(error)).toBe("Changed");
  });

  it("ignores lists that are not lists", async () => {
    const body = { detail: "No.", errors: "x", conflicts: { 0: "x" } };
    const { problem } = await failure(422, JSON.stringify(body));
    expect(problem.detail).toBe("No.");
    expect(problem.errors ?? []).toEqual([]);
    expect(problem.conflicts ?? []).toEqual([]);
  });

  it.each([
    ["a page of a proxy", 502, "<html><h1>Bad gateway</h1></html>", "text/html"],
    ["nothing", 503, "", "application/problem+json"],
    ["a cut answer", 500, '{"title": "Err', "application/problem+json"],
    ["JSON that is not a problem", 500, '["x"]', "application/json"],
    ["JSON without a text", 500, '{"title": 7}', "application/json"],
    ["null", 500, "null", "application/json"],
    ["a page in place of the data", 200, "<html></html>", "text/html"],
  ])("says that it did not come from the API: %s", async (_, status, body, type) => {
    const error = await failure(status, body, type);
    expect(error.status).toBe(status);
    expect(error.code).toBe("foreign_answer");
    expect(errorMessage(error)).toContain("What answered is not the API of this server");
    expect(errorMessage(error)).toContain(`HTTP status ${String(status)}`);
  });
});

it("does not take a request that the page gave up for an answer that is cut", async () => {
  const controller = new AbortController();
  vi.spyOn(transportModule, "transport").mockImplementation(() => {
    const response = new Response("{");
    controller.abort();
    return Promise.resolve(response);
  });
  await expect(api.me(controller.signal)).rejects.not.toBeInstanceOf(ApiError);
});
