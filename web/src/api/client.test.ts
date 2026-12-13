import { describe, expect, it, onTestFinished, vi } from "vitest";
import { api, ApiError, errorMessage, fieldError, setUnauthorizedListener } from "./client";
import * as transportModule from "./transport";

const signal = new AbortController().signal;

/** The error of a request answered like this. */
async function failure(
  status: number,
  body: string,
  type = "application/problem+json",
  headers: Record<string, string> = {},
) {
  vi.spyOn(transportModule, "transport").mockImplementation(() =>
    Promise.resolve(new Response(body, { status, headers: { "Content-Type": type, ...headers } })),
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

  it.each([
    ['{"title": "Failed", "detail": "Why."}', "Why."],
    ['{"title": "Failed", "detail": ""}', "Failed"],
    ['{"title": "Failed", "detail": " \\n"}', "Failed"],
    ['{"title": "", "detail": "Why."}', "Why."],
    [
      '{"title": "", "detail": ""}',
      "The server answered with an error, without saying why (HTTP status 500).",
    ],
    ['{"detail": ""}', "The server answered with an error, without saying why (HTTP status 500)."],
  ])("always has something to read: %s", async (body, text) => {
    const error = await failure(500, body);
    expect(errorMessage(error)).toBe(text);
    expect(error.message).toBe(text);
  });

  it("has a title of its own when it brings only the text", async () => {
    expect((await failure(500, '{"detail": "No."}')).problem.title).toBe(
      "The server answered with an error, without saying why (HTTP status 500).",
    );
  });

  it("leaves out an item that says nothing, so that the whole error is shown", async () => {
    const body = { detail: "No.", errors: [{ index: null, field: "name", detail: "" }] };
    const error = await failure(422, JSON.stringify(body));
    expect(fieldError(error, "name")).toBeUndefined();
    expect(errorMessage(error)).toBe("No.");
  });

  it("is cut when it is too long, and not in the middle of a character", async () => {
    const detail = `${"x".repeat(999)}😀${"y".repeat(5000)}`;
    const error = await failure(
      500,
      JSON.stringify({ title: detail, detail, errors: [{ index: 0, field: null, detail }] }),
    );
    const cut = `${"x".repeat(999)}…`;
    expect(errorMessage(error)).toBe(cut);
    expect(error.problem.title).toBe(cut);
    expect(error.problem.errors?.[0]?.detail).toBe(cut);
    const whole = "x".repeat(1000);
    expect(errorMessage(await failure(500, JSON.stringify({ detail: whole })))).toBe(whole);
  });

  it("has no hidden character in what goes to the console", async () => {
    const { message } = await failure(500, '{"detail": "a\\u202eb"}');
    expect(message).toBe("a[U+202E]b");
  });

  const served = "Sun, 13 Dec 2026 10:00:00 GMT";

  it.each([
    ["1", "in 1 second"],
    ["30", "in 30 seconds"],
    ["100", "in 2 minutes"],
    ["900", "in 15 minutes"],
    ["901", "in 16 minutes"],
    ["6000", "in 2 hours"],
    // Compared with the clock of the server, whatever the one of the browser says.
    ["Sun, 13 Dec 2026 10:01:00 GMT", "in 60 seconds"],
  ])("says when to try again: Retry-After: %s", async (retry, when) => {
    const headers = { "Retry-After": retry, Date: served };
    const error = await failure(429, '{"detail": "Too many requests."}', undefined, headers);
    expect(errorMessage(error)).toBe(`Too many requests. You can try again ${when}.`);
    const proxy = await failure(429, "<html></html>", "text/html", headers);
    expect(proxy.code).toBe("foreign_answer");
    expect(errorMessage(proxy)).toContain(`You can try again ${when}.`);
  });

  it("uses the clock of the browser when the answer has no date", async () => {
    vi.useFakeTimers({ toFake: ["Date"], now: new Date("2026-12-13T10:00:00Z") });
    onTestFinished(() => {
      vi.useRealTimers();
    });
    const headers = { "Retry-After": "Sun, 13 Dec 2026 10:00:20 GMT" };
    const error = await failure(429, '{"detail": "Too many requests."}', undefined, headers);
    expect(errorMessage(error)).toBe("Too many requests. You can try again in 20 seconds.");
  });

  it.each(["", "0", "-5", "soon", "99999999", "Sun, 13 Dec 2026 09:00:00 GMT"])(
    "does not invent when to try again: Retry-After: %s",
    async (retry) => {
      const headers = { "Retry-After": retry, Date: served };
      const error = await failure(429, '{"detail": "Too many requests."}', undefined, headers);
      expect(errorMessage(error)).toBe("Too many requests.");
    },
  );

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
