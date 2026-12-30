import { describe, expect, it, onTestFinished, vi } from "vitest";
import {
  api,
  ApiError,
  currentGenerateRule,
  currentRecordGroup,
  currentTsigKey,
  currentUser,
  currentView,
  currentZone,
  errorMessage,
  fieldError,
  mayBeDone,
  setExpectedAccount,
  setSessionListener,
} from "./client";
import { problemMessage, problemMessages } from "./problem";
import { plain, untrusted } from "../untrusted";
import * as transportModule from "./transport";
import type { NewToken, NewTsigKey } from "./types";
import codes from "./problem-codes.json";

const contract = Object.entries(codes).map(([code, facts]) => ({ code, ...facts }));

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
  editable: true,
  inactive_reason: null,
  version: "7",
  updated_at: "2026-12-13T10:00:00Z",
  updated_by: "admin",
  superseded_by: [],
  supersedes: [],
};

describe("an answer that is an error", () => {
  it("has the status of the answer, and not the one of its body", async () => {
    const listener = vi.fn();
    const forbidden = vi.fn();
    setSessionListener({ ended: listener, forbidden });
    const body = { title: "Ended", status: 200, code: "authentication_required" };
    expect((await failure(401, JSON.stringify(body))).status).toBe(401);
    expect(listener).toHaveBeenCalledTimes(1);
    const other = { ...body, status: 401 };
    expect((await failure(500, JSON.stringify(other))).status).toBe(500);
    expect(listener).toHaveBeenCalledTimes(1);
    // Others answer 401 too, and the API does it also for a wrong password.
    for (const code of ["session_required", "invalid_credentials", ""]) {
      expect((await failure(401, JSON.stringify({ ...body, code }))).status).toBe(401);
    }
    expect(listener).toHaveBeenCalledTimes(1);
    await failure(401, JSON.stringify({ ...body, code: "wrong_account" }));
    expect(listener).toHaveBeenCalledTimes(2);
    await failure(500, JSON.stringify({ ...body, code: "wrong_account" }));
    expect(listener).toHaveBeenCalledTimes(2);
    for (const [status, code] of [
      [403, "forged_request"],
      [403, "credential_not_accepted"],
      [502, "forbidden"],
    ] as const) {
      expect((await failure(status, JSON.stringify({ ...body, code }))).status).toBe(status);
    }
    expect(forbidden).not.toHaveBeenCalled();
    await failure(403, JSON.stringify({ ...body, code: "forbidden" }));
    expect(forbidden).toHaveBeenCalledTimes(1);
    setSessionListener(undefined);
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
          { index: 0, field: "ttl", name: "www", type: "A", detail: "Too long." },
          { index: "0", field: 3, name: 4, type: {}, detail: "Of the whole." },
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
        { index: 0, field: "ttl", name: "www", type: "A", detail: "Too long." },
        { index: null, field: null, name: null, type: null, detail: "Of the whole." },
      ],
      conflicts: [conflict, { ...conflict, current: null }],
    });
    expect(errorMessage(error)).toBe("Changed");
  });

  it("reads available_at when null or a valid instant, and ignores other values", async () => {
    const at = "2026-12-13T10:30:00Z";
    const body = (available_at: unknown) =>
      JSON.stringify({ title: "Conflict", code: "dnssec_waiting", detail: "Wait.", available_at });
    expect((await failure(409, body(at))).problem.available_at).toBe(at);
    expect((await failure(409, body(null))).problem.available_at).toBeNull();
    expect((await failure(409, body("not-a-date"))).problem.available_at).toBeUndefined();
    expect((await failure(409, body(123))).problem.available_at).toBeUndefined();
  });

  it("has the account as it is now, when it is one", async () => {
    const user = {
      username: "bob",
      email: null,
      administrator: false,
      must_change_password: false,
      active: true,
      created_at: "2026-12-13T10:00:00Z",
      last_sign_in_at: null,
      version: "v2",
    };
    const refusal = (status: number, current: unknown, code = "version_conflict") =>
      failure(status, JSON.stringify({ title: "Changed", code, current }));
    expect(currentUser(await refusal(412, user))).toEqual(user);
    for (const error of [
      await refusal(412, null),
      await refusal(412, { ...user, administrator: "no" }),
      await refusal(412, undefined),
      await refusal(500, user),
      await refusal(409, user, "user_exists"),
      new Error("x"),
    ]) {
      expect(currentUser(error)).toBeUndefined();
    }
  });

  it("has the view as it is now, when it is one", async () => {
    const view = {
      name: "internal",
      priority: 10,
      networks: ["192.0.2.0/24"],
      countries: ["BR"],
      private: false,
      sets: 1,
      inactive: 0,
      version: "v2",
    };
    const refusal = (status: number, current: unknown, code = "version_conflict") =>
      failure(status, JSON.stringify({ title: "Changed", code, current }));
    expect(currentView(await refusal(412, view))).toEqual(view);
    for (const error of [
      await refusal(412, null),
      await refusal(412, { ...view, priority: "10" }),
      await refusal(412, undefined),
      await refusal(500, view),
      await refusal(409, view, "name_in_use"),
      new Error("x"),
    ]) {
      expect(currentView(error)).toBeUndefined();
    }
  });

  it("has the zone as it is now, when it is one", async () => {
    const zone = {
      name: "example.net",
      kind: "primary",
      role: "administrator",
      rrset_count: 2,
      inactive_rrset_count: 0,
      serial: 1769860800,
      updated_at: "2026-12-13T10:00:00Z",
      dnssec: "unsigned",
      query_log: { enabled: false, until: null },
      ecs_enabled: false,
      stale_challenges: [],
      content_version: "v1",
      version: "v2",
    };
    const refusal = (status: number, current: unknown, code = "version_conflict") =>
      failure(status, JSON.stringify({ title: "Changed", code, current }));
    expect(currentZone(await refusal(412, zone))).toEqual(zone);
    for (const error of [
      await refusal(412, null),
      await refusal(412, { ...zone, serial: "bad" }),
      await refusal(412, undefined),
      await refusal(500, zone),
      await refusal(409, zone, "zone_exists"),
      new Error("x"),
    ]) {
      expect(currentZone(error)).toBeUndefined();
    }
  });

  it("has the record group as it is now, and reads Record Group problem codes", async () => {
    const group = {
      name: "std-site-01",
      description: "Web",
      disabled: false,
      allow_apex_ns: false,
      rrset_count: 3,
      inactive_rrset_count: 0,
      zone_count: 2,
      created_at: "2026-12-13T10:00:00Z",
      updated_at: "2026-12-13T10:00:00Z",
      content_version: "v1",
      version: "v2",
    };
    const refusal = (status: number, current: unknown, code = "version_conflict") =>
      failure(status, JSON.stringify({ title: "Changed", code, current }));
    expect(currentRecordGroup(await refusal(412, group))).toEqual(group);
    expect(currentRecordGroup(await refusal(412, null))).toBeUndefined();
    expect(currentRecordGroup(new Error("x"))).toBeUndefined();

    for (const code of [
      "group_in_use",
      "duplicate_record_group",
      "group_apex_ns_forbidden",
      "group_merge_singleton",
      "too_many_record_groups",
    ] as const) {
      expect(problemMessage(code)).toBe(problemMessages[code]);
      expect(problemMessage(code)?.length).toBeGreaterThan(10);
    }
    const inUse = await failure(
      409,
      JSON.stringify({
        title: "Conflict",
        code: "group_in_use",
        detail: "In use.",
        zone_count: 2,
        zones: [
          { zone: "shop.example.com", view: null },
          { zone: "example.net", view: "internal" },
          { zone: 123, view: null },
        ],
      }),
    );
    expect(inUse.problem.zone_count).toBe(2);
    expect(inUse.problem.zones).toEqual([
      { zone: "shop.example.com", view: null },
      { zone: "example.net", view: "internal" },
    ]);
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

  it("shows the title when the part of a long text that is left says nothing", async () => {
    const detail = `${"\u200b \u0301".repeat(400)}Why.`;
    const error = await failure(500, JSON.stringify({ title: "Failed", detail }));
    expect(errorMessage(error)).toBe("Failed");
    const body = { title: "Failed", errors: [{ index: 0, field: null, detail }] };
    expect((await failure(500, JSON.stringify(body))).problem.errors).toEqual([]);
  });

  it("has a limit of errors about the parts of a request, and says how many are left", async () => {
    const errors = (count: number) =>
      Array.from({ length: count }, (_, index) => ({
        index,
        field: null,
        name: null,
        type: null,
        detail: "No.",
      }));
    const read = async (count: number) =>
      (await failure(422, JSON.stringify({ title: "Invalid", errors: errors(count) }))).problem
        .errors;
    expect(await read(100)).toEqual(errors(100));
    expect(await read(5000)).toEqual([
      ...errors(100),
      {
        index: null,
        field: null,
        name: null,
        type: null,
        detail: "Errors not shown here: 4900.",
      },
    ]);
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
    ["99", "in 99 seconds"],
    ["5999", "in 100 minutes"],
    ["6000", "in 2 hours"],
    ["864000", "in 240 hours"],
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

  it.each([
    "",
    "0",
    "-5",
    "soon",
    "30s",
    "in 30",
    "13 Dec 2026 10:01 GMT",
    "2026-12-13T10:01:00Z",
    "864001",
    "99999999",
    "Sun, 13 Dec 2026 09:00:00 GMT",
  ])("does not invent when to try again: Retry-After: %s", async (retry) => {
    const headers = { "Retry-After": retry, Date: served };
    const error = await failure(429, '{"detail": "Too many requests."}', undefined, headers);
    expect(errorMessage(error)).toBe("Too many requests.");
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

describe("a change without an answer of the API", () => {
  const token: NewToken = {
    name: "x",
    role: "viewer",
    zones: null,
    acme_only: false,
    acme_name: null,
    expires_at: null,
  };
  const key: NewTsigKey = {
    name: "x",
    algorithm: "hmac-sha256",
    acme_only: false,
    acme_name: null,
    expires_at: null,
  };
  const target = { scope: "instant", batch: "1" } as const;
  const change = () => api.saveBatch("example.net", []);

  const answers = (make: () => Response) =>
    vi.spyOn(transportModule, "transport").mockImplementation(
      () =>
        new Promise((resolve) => {
          resolve(make());
        }),
    );
  const errorOf = async (run: () => Promise<unknown>) => {
    const error = await run().then(
      () => undefined,
      (reason: unknown) => reason,
    );
    return {
      text: plain(errorMessage(error)),
      done: mayBeDone(error),
      code: error instanceof ApiError ? error.code : undefined,
    };
  };
  const fallen = () => {
    throw new TypeError("Failed to fetch");
  };
  const page = (status: number) => () => new Response("<html></html>", { status });
  const problem = (status: number, body: object) => () => Response.json(body, { status });
  const gateway = (status: number, code: string) => problem(status, { title: "Stopped", code });
  /** What `fetch` gives for an answer that asks to send the request to another address. */
  const redirection = () => {
    const response = Response.error();
    Object.defineProperty(response, "type", { value: "opaqueredirect" });
    return response;
  };
  const saved = () => {
    return Response.json({
      batch: "1",
      changes: [],
      problems: [],
      warnings: [],
      content_version: "1",
    });
  };
  /** The answer of the other address, when somebody followed it. */
  const followed = () => {
    const response = saved();
    Object.defineProperty(response, "redirected", { value: true });
    return response;
  };

  it.each<[string, () => Response]>([
    ["a page of a proxy", page(200)],
    ["a cut answer", () => new Response('{"id": ')],
    ["another form", () => Response.json({})],
    ["nothing inside", () => new Response(null, { status: 204 })],
    ["no connection", fallen],
    ["a proxy without the server (502)", page(502)],
    ["a proxy that waited for the server (504)", page(504)],
    ["an error without anything to read (500)", () => new Response("", { status: 500 })],
    ["a page that says that the service stopped (503)", page(503)],
    ["a page that refuses it, from who is in the middle (413)", page(413)],
    ["JSON that is not a problem", problem(500, { error: "x" })],
    ["a problem that is not of the API, without a code", problem(503, { title: "Stopped" })],
    ["a problem with an empty code", problem(503, { title: "Stopped", code: "" })],
    ["a problem of a proxy (502)", problem(502, { title: "Bad gateway", code: "upstream" })],
    ["a problem of a proxy (504)", problem(504, { title: "Timeout", code: "upstream" })],
    ["a problem of a proxy that refuses it (403)", problem(403, { title: "No", code: "blocked" })],
    ["a code of the API with a status of somebody else", gateway(502, "storage_unavailable")],
    ["a code that only looks like one of the list", gateway(500, "constructor")],
    ["a disk that failed at the confirmation", gateway(500, "result_unknown")],
  ])("may have been made: %s", async (_, make) => {
    answers(make);
    const { text, done } = await errorOf(change);
    expect(done).toBe(true);
    // What is not known: that the server accepted it, or that it did not.
    expect(text).not.toMatch(/accepted|refused|nothing was/i);
  });

  it.each<[string, () => Response]>([
    ["no connection", fallen],
    ["a page of a proxy", page(502)],
    ["a disk that failed at the confirmation", gateway(500, "result_unknown")],
    ["a redirection", redirection],
    ["a redirection that was followed", followed],
  ])("says so: %s", async (_, make) => {
    answers(make);
    expect((await errorOf(change)).text).toContain("What you asked may have been done, or not.");
  });

  it.each(contract)("is what the contract says of each code: $code", async (item) => {
    const { code, status, done } = item;
    answers(problem(status, { title: "No.", code }));
    const error = await errorOf(change);
    expect({ code: error.code, done: error.done }).toEqual({ code, done: done !== "nothing" });
    if (done === "nothing") expect(error.text).toBe("No.");
    // The same code with another status is of somebody else.
    answers(problem(status === 500 ? 503 : 500, { title: "No.", code }));
    expect((await errorOf(change)).done).toBe(true);
  });

  it("takes the answer of another address for nothing, also when it looks right", async () => {
    answers(followed);
    expect((await errorOf(change)).code).toBe("redirected");
    answers(saved);
    await expect(change()).resolves.toMatchObject({ batch: "1" });
  });

  it("does not follow a redirection, which could turn it into a reading", async () => {
    const spy = answers(() => new Response(null, { status: 204 }));
    await api.logout();
    expect(spy.mock.calls.map(([, init]) => init.redirect)).toEqual(["manual"]);
    answers(redirection);
    const { text, code } = await errorOf(change);
    expect(code).toBe("redirected");
    expect(text).toContain("it sent this request to another address");
  });

  it.each([
    ["token", () => api.createToken(token)],
    ["key", () => api.createTsigKey("example.net", key)],
  ])("has lost the secret that it shows only once: %s", async (what, run) => {
    const unsure = gateway(500, "result_unknown");
    for (const make of [() => Response.json({}), page(502), fallen, redirection, unsure]) {
      answers(make);
      const { text, done } = await errorOf(run);
      expect(done).toBe(true);
      expect(text).toContain(`If it was done, the secret of the ${what} is lost`);
      expect(text).toContain(`Remove the ${what} if it is on the list, and create another one`);
    }
  });

  it.each<[string, () => Promise<unknown>]>([
    ["something that is only read", () => api.me(signal)],
    ["the dry run of a batch", () => api.planBatch("example.net", [], signal)],
    ["the plan of a restoration", () => api.planRestore("example.net", target, signal)],
    ["a sign-in", () => api.login("admin", "x")],
    ["a sign-out", () => api.logout()],
  ])("is not what is said of %s", async (_, run) => {
    for (const status of [200, 502]) {
      answers(page(status));
      const { text, done } = await errorOf(run);
      expect(done).toBe(false);
      expect(text).toContain("What answered is not the API of this server");
      expect(text).not.toContain("may have been done");
    }
    answers(redirection);
    const other = await errorOf(run);
    expect(other.done).toBe(false);
    expect(other.text).toContain("it sent this request to another address. If there is a proxy");
    answers(fallen);
    const { text, done } = await errorOf(run);
    expect(done).toBe(false);
    expect(text).toBe("The server did not answer. Check your connection and try again.");
  });

  it("says what it read before: a version, or nothing", async () => {
    const spy = answers(() => Response.json({}));
    const sent = async (run: () => Promise<unknown>) => {
      await run().catch(() => undefined);
      const headers = new Headers(spy.mock.calls.at(-1)?.[1].headers);
      return [headers.get("If-Match"), headers.get("If-None-Match")];
    };
    const permission = { zone: untrusted("example.net"), role: "viewer", version: "7" } as const;
    const give = (current: typeof permission | null) => () =>
      api.setPermission("viewer", "example.net", "editor", current);
    expect(await sent(give(null))).toEqual([null, "*"]);
    expect(await sent(give(permission))).toEqual(['"7"', null]);
    expect(await sent(() => api.restore("example.net", target, "9"))).toEqual(['"9"', null]);
    expect(await sent(() => api.planRestore("example.net", target, signal))).toEqual([null, null]);
    expect(await sent(() => api.planBatch("example.net", [], signal))).toEqual([null, null]);
    expect(await sent(change)).toEqual([null, null]);
  });

  it("sends X-UDNS-Account on session requests, percent-encoded, and never on sign-in or sign-out", async () => {
    const spy = vi
      .spyOn(transportModule, "transport")
      .mockImplementation(() => Promise.resolve(new Response(null, { status: 204 })));
    const header = async (run: () => Promise<unknown>) => {
      await run().catch(() => undefined);
      return new Headers(spy.mock.calls.at(-1)?.[1].headers).get("X-UDNS-Account");
    };
    setExpectedAccount(undefined);
    expect(await header(() => api.me(signal))).toBeNull();
    setExpectedAccount("jos\u00e9");
    expect(await header(() => api.me(signal))).toBe("jos%C3%A9");
    expect(await header(() => api.saveBatch("example.net", []))).toBe("jos%C3%A9");
    expect(await header(() => api.login("admin", "x"))).toBeNull();
    expect(await header(() => api.logout())).toBeNull();
    setExpectedAccount(undefined);
  });

  it("is known not to be made when it could not even be written", async () => {
    const spy = answers(() => Response.json({}));
    const { done, code } = await errorOf(() => api.restore("example.net", target, "\u2603"));
    expect({ done, code }).toEqual({ done: false, code: "not_sent" });
    expect(spy).not.toHaveBeenCalled();
  });

  it.each<[string, string, boolean[], boolean]>([
    ["there was no network", "ns1.example.net", [false, false], false],
    ["the network came back meanwhile", "ns1.example.net", [false, true], true],
    ["the network fell after it was sent", "ns1.example.net", [true, false], true],
    ["this machine is the server: localhost", "localhost", [false, false], true],
    ["this machine is the server: 127.0.0.1", "127.0.0.1", [false, false], true],
    ["this machine is the server: ::1", "[::1]", [false, false], true],
    ["its name only looks like this machine", "localhost.example.net", [false, false], false],
  ])("when %s", async (_, hostname, network, maybe) => {
    vi.stubGlobal("location", { hostname });
    onTestFinished(() => {
      vi.unstubAllGlobals();
    });
    const online = vi.spyOn(navigator, "onLine", "get");
    for (const now of network) online.mockReturnValueOnce(now);
    answers(fallen);
    const { text, done, code } = await errorOf(change);
    expect(done).toBe(maybe);
    expect(code).toBe(maybe ? "no_answer" : "not_sent");
    if (!maybe) expect(text).toContain("this was not sent");
  });

  it("may have been made when an error of this program stops the rest", () => {
    expect(mayBeDone(new TypeError("x"))).toBe(true);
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

describe("request timeouts and query export", () => {
  it("maps a hung request timeout to no_answer, keeping uncertain accurate", async () => {
    vi.useFakeTimers();
    onTestFinished(() => {
      vi.useRealTimers();
    });
    vi.spyOn(transportModule, "transport").mockImplementation(() => new Promise(() => undefined));

    const readPromise = api.me(new AbortController().signal).then(
      () => undefined,
      (err: unknown) => err,
    );
    await vi.advanceTimersByTimeAsync(60_000);
    const readError = await readPromise;
    expect(readError).toBeInstanceOf(ApiError);
    expect((readError as ApiError).code).toBe("no_answer");
    expect(mayBeDone(readError)).toBe(false);

    const writePromise = api.saveBatch("example.net", []).then(
      () => undefined,
      (err: unknown) => err,
    );
    await vi.advanceTimersByTimeAsync(60_000);
    const writeError = await writePromise;
    expect(writeError).toBeInstanceOf(ApiError);
    expect((writeError as ApiError).code).toBe("no_answer");
    expect(mayBeDone(writeError)).toBe(true);
  });

  it("supports custom status timeout and exports queries as NDJSON and CSV", async () => {
    const spy = vi
      .spyOn(transportModule, "transport")
      .mockResolvedValueOnce(
        new Response('{"name":"www.example.net"}\n', {
          status: 200,
          headers: { "Content-Type": "application/x-ndjson; charset=utf-8" },
        }),
      )
      .mockResolvedValueOnce(
        new Response("time,zone\n2026-01-31T12:00:00Z,example.net\n", {
          status: 200,
          headers: { "Content-Type": "text/csv; charset=utf-8" },
        }),
      );
    const ndjson = await api.exportQueries({ format: "ndjson", zone: "example.net", limit: 25 });
    expect(ndjson).toContain("www.example.net");
    expect(spy.mock.calls[0]?.[0]).toBe(
      "/api/v1/query-log/export?format=ndjson&zone=example.net&limit=25",
    );
    const csv = await api.exportQueries({ format: "csv", transport: "udp" });
    expect(csv).toContain("time,zone");
    expect(spy.mock.calls[1]?.[0]).toBe("/api/v1/query-log/export?format=csv&transport=udp");
  });

  it("fetches a single stored RRset with optional view via getRRset", async () => {
    const spy = vi
      .spyOn(transportModule, "transport")
      .mockResolvedValueOnce(
        new Response(JSON.stringify(set), {
          status: 200,
          headers: { "Content-Type": "application/json", ETag: '"7"' },
        }),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify(set), {
          status: 200,
          headers: { "Content-Type": "application/json", ETag: '"7"' },
        }),
      );
    const direct = await api.getRRset("shop.example.com", "@", "TXT");
    expect(direct.version).toBe("7");
    expect(spy.mock.calls[0]?.[0]).toBe("/api/v1/zones/shop.example.com/rrsets/%40/TXT");
    await api.getRRset("shop.example.com", "www", "A", "internal", new AbortController().signal);
    expect(spy.mock.calls[1]?.[0]).toBe(
      "/api/v1/zones/shop.example.com/rrsets/www/A?view=internal",
    );
  });

  it("reads currentTsigKey on 412 conflict and keeps reauth_required out of forbidden()", async () => {
    const forbidden = vi.fn();
    setSessionListener({ ended: vi.fn(), forbidden });
    vi.spyOn(transportModule, "transport").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          type: "about:blank",
          title: "Forbidden",
          status: 403,
          code: "reauth_required",
          detail: "Confirm your current password.",
        }),
        { status: 403, headers: { "Content-Type": "application/problem+json" } },
      ),
    );
    await expect(
      api.exportTsigKey("example.net", "tsig1", { format: "base64" }),
    ).rejects.toMatchObject({ status: 403, code: "reauth_required" });
    expect(forbidden).not.toHaveBeenCalled();

    const conflictErr = new ApiError({
      type: "about:blank",
      title: untrusted("Precondition Failed"),
      status: 412,
      code: "version_conflict",
      detail: untrusted("The key changed."),
      current: {
        id: "tsig1",
        name: "certbot-web1",
        key_name: "certbot-web1.example.net",
        algorithm: "hmac-sha256",
        owner: "editor",
        acme_only: true,
        acme_name: null,
        allow_transfer_eligible: false,
        private_status: "present",
        created_at: "2026-01-31T12:00:00Z",
        expires_at: null,
        version: "v2",
      },
    });
    expect(currentTsigKey(conflictErr)?.version).toBe("v2");
    expect(currentTsigKey(new Error("other"))).toBeUndefined();
    setSessionListener(undefined);
  });

  it("handles F21 $GENERATE routes, dry_run, If-Match, currentGenerateRule, and importZone generate_mode", async () => {
    const sampleRule = {
      id: "gen-1",
      zone: "example.net",
      view: null,
      priority: 10,
      disabled: false,
      comment: "Pool",
      mode: "range",
      start: 1,
      stop: 10,
      step: 1,
      lhs: "host-$",
      ttl: 3600,
      type: "A",
      rhs: "192.0.2.$",
      directive: "$GENERATE 1-10 host-$ 3600 IN A 192.0.2.$",
      linked_pair: false,
      linked_zone: null,
      linked_view: null,
      suppress_paired_override: true,
      override_mode: "rrtype",
      expand_in_xfr: false,
      inherited_pair: false,
      source_zone: null,
      source_view: null,
      status: "active",
      warning: null,
      range_count: 10,
      range_exact: true,
      version: "v9",
    };
    const spy = vi
      .spyOn(transportModule, "transport")
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ items: [sampleRule], warnings: [] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            dry_run: true,
            rule: sampleRule,
            samples: [
              {
                position: "first",
                name: "host-1.example.net.",
                type: "A",
                ttl: 3600,
                records: ["192.0.2.1"],
              },
            ],
            paired_samples: [],
            warnings: [],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify(sampleRule), {
          status: 200,
          headers: { "Content-Type": "application/json", ETag: '"v9"' },
        }),
      )
      .mockResolvedValueOnce(new Response(null, { status: 204 }))
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            qname: "host-1.example.net",
            type: "A",
            source: "generate",
            nodata: false,
            rrsets: [
              {
                name: "host-1.example.net.",
                type: "A",
                ttl: 3600,
                records: ["192.0.2.1"],
              },
            ],
            matched_rule_id: "gen-1",
            inherited_pair: false,
            override_active: false,
            paired_override_suppressed: false,
            paired_preview: null,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            format: "bind",
            imported: 0,
            generate_rules: 1,
            skipped: 0,
            dry_run: true,
            warnings: [],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      );

    const listed = await api.listGenerateRules("example.net", "internal", signal);
    expect(listed.items).toHaveLength(1);
    expect(spy.mock.calls[0]?.[0]).toBe("/api/v1/zones/example.net/generate?view=internal");

    const dry = await api.createGenerateRule(
      "example.net",
      { directive: "$GENERATE 1-10 host-$ 3600 IN A 192.0.2.$" },
      { dryRun: true, view: "internal", signal },
    );
    expect(dry.dry_run).toBe(true);
    expect(spy.mock.calls[1]?.[0]).toBe(
      "/api/v1/zones/example.net/generate?dry_run=true&view=internal",
    );

    const updated = await api.updateGenerateRule(
      "example.net",
      "gen-1",
      { directive: "$GENERATE 1-10 host-$ 3600 IN A 192.0.2.$" },
      "v8",
      "internal",
    );
    expect(updated.version).toBe("v9");
    expect(spy.mock.calls[2]?.[0]).toBe("/api/v1/zones/example.net/generate/gen-1?view=internal");
    expect(new Headers(spy.mock.calls[2]?.[1].headers).get("If-Match")).toBe('"v8"');

    await api.deleteGenerateRule("example.net", "gen-1", "v9", "internal");
    expect(spy.mock.calls[3]?.[0]).toBe("/api/v1/zones/example.net/generate/gen-1?view=internal");
    expect(new Headers(spy.mock.calls[3]?.[1].headers).get("If-Match")).toBe('"v9"');

    const prev = await api.previewGenerateRule(
      "example.net",
      { qname: "host-1.example.net", type: "A" },
      "internal",
      signal,
    );
    expect(prev.source).toBe("generate");
    expect(spy.mock.calls[4]?.[0]).toBe("/api/v1/zones/example.net/generate/preview?view=internal");

    const imp = await api.importZone(
      "example.net",
      {
        format: "bind",
        content: "$GENERATE 1-10 host-$ 3600 IN A 192.0.2.$\n",
        generate_mode: "dynamic",
      },
      true,
    );
    expect(imp.generate_rules).toBe(1);
    expect(JSON.parse(spy.mock.calls[5]?.[1].body as string)).toMatchObject({
      generate_mode: "dynamic",
    });

    const genConflict = new ApiError({
      type: "about:blank",
      title: untrusted("Precondition Failed"),
      status: 412,
      code: "version_conflict",
      detail: untrusted("The rule changed."),
      current: sampleRule,
    });
    expect(currentGenerateRule(genConflict)?.version).toBe("v9");
    expect(currentGenerateRule(new Error("other"))).toBeUndefined();
    const deletedGenConflict = await failure(
      412,
      JSON.stringify({
        type: "about:blank",
        title: "Conflict",
        status: 412,
        code: "version_conflict",
        detail: "The rule was deleted.",
        current: null,
      }),
    );
    expect(deletedGenConflict.problem.current).toBeNull();
    expect(currentGenerateRule(deletedGenConflict)).toBeUndefined();
  });
});
