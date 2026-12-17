import { describe, expect, it, vi } from "vitest";
import { api, ApiError } from "../api/client";
import * as transportModule from "../api/transport";
import type { Change, Dnssec, DnssecOptions, RRset } from "../api/types";
import { scenario } from "./scenario";
import { raw } from "../untrusted";
import { simulation } from "./server";
import { simulatedPassword } from "./state";

const { transport } = transportModule;
const { signal } = new AbortController();
const fromInterface = { "X-UDNS-Request": "web" };
const signIn = (username: string) => api.login(username, simulatedPassword);
const changePassword = (password: string) =>
  api.changePassword({ current_password: simulatedPassword, new_password: password });

async function failure(promise: Promise<unknown>): Promise<ApiError> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof ApiError) return error;
    throw error;
  }
  throw new Error("the request was accepted");
}

async function readSet(name: string, type: string): Promise<RRset> {
  const page = await api.rrsets("example.net", { search: name, type }, null, signal);
  const set = page.items.find((s) => raw(s.name) === raw(name));
  if (set === undefined) throw new Error(`no ${name} ${type}`);
  return set;
}

const put = (name: string, type: string, records: string[], version: string | null): Change => ({
  op: "put",
  name,
  type,
  ttl: 300,
  records,
  version,
});

describe("session", () => {
  it("requires a session and gives the same error for a wrong name and a wrong password", async () => {
    expect((await failure(api.zones("", null, signal))).status).toBe(401);
    const unknown = await failure(api.login("nobody", "x"));
    const wrong = await failure(api.login("admin", "x"));
    expect(unknown.message).toBe(wrong.message);
  });

  it("makes the person wait after 5 failures", async () => {
    for (let i = 0; i < 5; i++) await failure(api.login("admin", "x"));
    expect((await failure(signIn("admin"))).status).toBe(429);
  });

  it("only lets a new account change its password", async () => {
    await signIn("newcomer");
    expect((await failure(api.zones("", null, signal))).code).toBe("password_change_required");
    const reuse = await failure(changePassword(simulatedPassword));
    expect(reuse.status).toBe(422);
    await failure(changePassword("the newcomer phrase"));
    await failure(changePassword("password1234"));
    await changePassword("a long phrase of mine");
    expect((await api.zones("", null, signal)).items).toEqual([]);
  });

  it("asks for the current password of the account in use", async () => {
    await signIn("admin");
    const own = await api.user("admin", signal);
    const refused = await failure(api.updateUser(own, { password: "a long phrase of mine" }));
    expect([refused.status, refused.code]).toEqual([422, "invalid_request"]);
  });
});

describe("forged requests", () => {
  it("sends with every change the header that another site cannot send", async () => {
    const spy = vi.spyOn(transportModule, "transport");
    await signIn("admin");
    const zone = await api.zone("example.net", signal);
    await api.deleteZone(zone);
    const sent = spy.mock.calls.map(([, init]) => ({
      method: init.method,
      header: new Headers(init.headers).get("X-UDNS-Request"),
    }));
    expect(sent).toEqual([
      { method: "POST", header: "web" },
      { method: "GET", header: null },
      { method: "DELETE", header: "web" },
    ]);
  });

  it("refuses a change without it, even with a session", async () => {
    await signIn("admin");
    const response = await transport("/api/v1/zones/example.net", {
      method: "DELETE",
      headers: { "If-Match": "*" },
    });
    expect(response.status).toBe(403);
    expect(((await response.json()) as { code: string }).code).toBe("forged_request");
    expect((await transport("/api/v1/zones/example.net", {})).status).toBe(200);
  });

  it("refuses a session of another account when X-UDNS-Account is sent", async () => {
    await signIn("admin");
    expect((await transport("/api/v1/me", { headers: { "X-UDNS-Account": "ADMIN" } })).status).toBe(
      200,
    );
    const wrong = await transport("/api/v1/me", { headers: { "X-UDNS-Account": "editor" } });
    expect(wrong.status).toBe(401);
    expect(((await wrong.json()) as { code: string }).code).toBe("wrong_account");
    for (const bad of ["%zz", "", "   "]) {
      const malformed = await transport("/api/v1/me", { headers: { "X-UDNS-Account": bad } });
      expect(malformed.status).toBe(400);
      expect(((await malformed.json()) as { code: string }).code).toBe("malformed_request");
    }
  });
});

describe("permissions", () => {
  it("shows each account only its zones, and 404 for the others", async () => {
    await signIn("viewer");
    const zones = (await api.zones("", null, signal)).items.map((z) => z.name);
    expect(zones).toEqual(["example.net", "example.org"]);
    expect((await failure(api.zone("example.com", signal))).status).toBe(404);
  });

  it("refuses to a viewer every change and the TSIG keys", async () => {
    await signIn("viewer");
    const set = await readSet("www", "A");
    const refused = [
      api.saveBatch("example.net", [put("www", "A", ["192.0.2.1"], set.version)]),
      api.restore("example.net", { scope: "batch", batch: "b1" }, "1"),
      api.tsigKeys("example.net", null, signal),
      api.users(null, signal),
      api.servers(null, signal),
      api.queryLogEntries("", null, signal),
      api.audit("", null, signal),
      api.accessLog("", null, signal),
      api.serverSwitch("debug", signal),
    ];
    for (const request of refused) expect((await failure(request)).status).toBe(403);
  });

  it("refuses to an editor what belongs to administrators", async () => {
    await signIn("editor");
    const zone = await api.zone("example.net", signal);
    const dnssec = await api.dnssec("example.net", signal);
    const refused = [
      api.createZones({ names: ["x.example"], nameservers: ["ns1.example.net."], contact: "a.b." }),
      api.deleteZone(zone),
      api.dnssecAction("example.net", "disable", dnssec.version),
      api.setZoneQueryLog(zone, { enabled: true, hours: null }),
      api.queryLogEntries("", null, signal),
    ];
    for (const request of refused) expect((await failure(request)).status).toBe(403);
  });

  it("takes the contact of a new zone only as the name of the SOA record", async () => {
    await signIn("admin");
    const zones = { names: ["x.example"], nameservers: ["ns1.example.net."] };
    for (const contact of ["a.b@example.net", "a..b.", "hostmaster.example.net"]) {
      const refused = await failure(api.createZones({ ...zones, contact }));
      expect(refused.status).toBe(422);
      expect(refused.problem.errors?.map((e) => e.field)).toEqual(["contact"]);
    }
    const { items } = await api.createZones({ ...zones, contact: "a\\.b.example.net." });
    expect(items.map((z) => z.name)).toEqual(zones.names);
  });

  it("does not let a token do more than its account", async () => {
    await signIn("editor");
    const token = {
      name: "t",
      role: "editor" as const,
      acme_only: false,
      acme_name: null,
      expires_at: null,
    };
    expect((await failure(api.createToken({ ...token, zones: ["example.org"] }))).status).toBe(422);
    expect((await api.createToken({ ...token, zones: ["example.net"] })).secret).not.toBe("");
  });
});

describe("batches", () => {
  it("asks for the version and refuses an old one with the current value", async () => {
    await signIn("editor");
    const set = await readSet("www", "A");
    await api.saveBatch("example.net", [put("www", "A", ["192.0.2.1"], set.version)]);
    const late = await failure(
      api.saveBatch("example.net", [put("www", "A", ["192.0.2.2"], set.version)]),
    );
    expect(late.status).toBe(412);
    expect(late.problem.conflicts?.[0]?.current?.records).toEqual(["192.0.2.1"]);
    const zone = await transport("/api/v1/zones/example.net/query-log", {
      method: "PUT",
      headers: fromInterface,
      body: JSON.stringify({ enabled: true, hours: null }),
    });
    expect(zone.status).toBe(403);
  });

  it("answers 428 without If-Match", async () => {
    await signIn("admin");
    const response = await transport("/api/v1/zones/example.net", {
      method: "DELETE",
      headers: fromInterface,
    });
    expect(response.status).toBe(428);
  });

  it.each([
    ["a CNAME beside other types", put("www", "CNAME", ["a.example.org."], null)],
    ["a CNAME at the zone", put("@", "CNAME", ["a.example.org."], null)],
    ["an MX to a CNAME", put("new", "MX", ["10 docs.example.net."], null)],
    ["an invalid address", put("new", "A", ["192.0.2.300"], null)],
    ["an incomplete record", put("new", "MX", ["10"], null)],
    ["an empty set", put("new", "A", [], null)],
    ["a repeated record", put("new", "A", ["192.0.2.1", "192.0.2.1"], null)],
    ["an invalid name", put("a b", "A", ["192.0.2.1"], null)],
    ["a type that is not edited", put("new", "RRSIG", ["x"], null)],
    ["an invalid TTL", { ...put("new", "A", ["192.0.2.1"], null), ttl: -1 }],
  ])("refuses %s and saves nothing", async (_, change) => {
    await signIn("editor");
    const before = await api.zone("example.net", signal);
    const error = await failure(
      api.saveBatch("example.net", [put("fine", "A", ["192.0.2.9"], null), change]),
    );
    expect(error.status).toBe(422);
    expect(error.problem.errors?.[0]?.index).toBe(1);
    expect((await api.zone("example.net", signal)).version).toBe(before.version);
  });

  it("keeps the SOA and NS of the zone", async () => {
    await signIn("editor");
    for (const type of ["SOA", "NS"]) {
      const set = await readSet("@", type);
      const error = await failure(
        api.saveBatch("example.net", [{ op: "delete", name: "@", type, version: set.version }]),
      );
      expect(error.problem.errors?.[0]?.detail).toContain(type);
    }
    expect((await failure(api.saveBatch("example.net", []))).status).toBe(422);
  });

  it("makes the older of two incompatible sets inactive, until the newer is deleted", async () => {
    await signIn("editor");
    expect(await readSet("blog", "CNAME")).toMatchObject({ active: false, superseded_by: ["A"] });
    const winner = await readSet("blog", "A");
    expect(winner).toMatchObject({ active: true, supersedes: ["CNAME"] });
    await api.saveBatch("example.net", [
      { op: "delete", name: "blog", type: "A", version: winner.version },
    ]);
    expect((await readSet("blog", "CNAME")).active).toBe(true);
  });
});

describe("history", () => {
  it("undoes a batch and brings the zone back to an instant", async () => {
    await signIn("editor");
    const read = async () => (await api.history("example.net", "", null, signal)).items;
    const start = (await read())[0];
    if (!start) throw new Error("no history");
    const old = await readSet("www", "A");
    const saved = await api.saveBatch("example.net", [
      put("www", "A", ["192.0.2.99"], old.version),
      put("new", "A", ["192.0.2.98"], null),
    ]);

    const instant = { scope: "instant", batch: start.id } as const;
    const plan = await api.planRestore("example.net", instant, signal);
    expect(plan.changes.map((c) => c.name).sort()).toEqual(["new", "www"]);
    expect((await failure(api.restore("example.net", instant, "0"))).status).toBe(412);
    await api.restore(
      "example.net",
      { scope: "batch", batch: saved.batch ?? "" },
      plan.content_version,
    );
    expect((await readSet("www", "A")).records).toEqual(old.records);
    expect((await api.planRestore("example.net", instant, signal)).changes).toEqual([]);

    const one = { scope: "rrset", batch: saved.batch ?? "", name: "www", type: "A" } as const;
    expect((await api.planRestore("example.net", one, signal)).changes).toEqual([]);
    expect((await api.history("example.net", "new", null, signal)).items).toHaveLength(2);
    await failure(api.planRestore("example.net", { scope: "batch", batch: "none" }, signal));
  });

  it("does not restore a value that makes the zone invalid", async () => {
    await signIn("editor");
    const first = (await api.history("example.net", "", null, signal)).items.at(-1);
    const target = { scope: "batch", batch: first?.id ?? "" } as const;
    const plan = await api.planRestore("example.net", target, signal);
    expect(plan.problems).not.toEqual([]);
    expect((await failure(api.restore("example.net", target, plan.content_version))).status).toBe(
      422,
    );
  });
});

describe("DNSSEC", () => {
  it("goes through signing, a key change and turning off, with the waits", async () => {
    await signIn("admin");
    const name = "shop.example.com";
    let state: Dnssec = await api.dnssec(name, signal);
    const act = async (...args: [Parameters<typeof api.dnssecAction>[1], DnssecOptions?]) => {
      state = await api.dnssecAction(name, args[0], state.version, args[1]);
      return state;
    };
    const wait = async () => {
      simulation.finishWaits();
      state = await api.dnssec(name, signal);
      return state;
    };

    expect((await failure(act("roll-key"))).code).toBe("dnssec_wrong_state");
    expect(await act("enable")).toMatchObject({ state: "awaiting_ds", denial: "nsec3" });
    expect((await act("confirm-ds")).state).toBe("active");
    const before = state.keys[0]?.key_tag;
    expect(await act("roll-key")).toMatchObject({
      state: "rolling",
      next_step: "wait_zone_ttl",
      allowed_actions: ["cancel"],
    });
    expect(await act("cancel")).toMatchObject({ state: "active", next_step: null });
    expect(state.keys.map((k) => k.key_tag)).toEqual([before]);

    await act("roll-key");
    expect(await wait()).toMatchObject({ next_step: "replace_ds", wait_until: null });
    expect(await act("confirm-ds", { ds_ttl: 3600 })).toMatchObject({
      next_step: "wait_ds_ttl",
      allowed_actions: [],
    });
    expect(await wait()).toMatchObject({ state: "active", next_step: null });
    expect(state.keys).toHaveLength(1);
    expect(state.keys[0]?.key_tag).not.toBe(before);

    expect((await act("set-denial", { denial: "nsec" })).denial).toBe("nsec");
    expect((await act("disable")).state).toBe("disabling");
    await act("confirm-ds-removed");
    expect(await wait()).toMatchObject({ state: "unsigned", keys: [], ds: [] });
  });
});

describe("accounts and servers", () => {
  it("keeps the last active administrator", async () => {
    await signIn("admin");
    const admin = await api.user("admin", signal);
    for (const request of [
      api.deleteUser(admin),
      api.updateUser(admin, { active: false }),
      api.updateUser(admin, { administrator: false }),
    ]) {
      expect((await failure(request)).code).toBe("last_administrator");
    }
  });

  it("does not let a server retire itself", async () => {
    await signIn("admin");
    const self = (await api.servers(null, signal)).items.find((s) => s.self);
    if (!self) throw new Error("no server");
    expect((await failure(api.retireServer(self))).code).toBe("own_server");
  });

  it("limits the debug mode to 72 hours", async () => {
    await signIn("admin");
    const set = async (enabled: boolean, hours: number | null) =>
      api.setServerSwitch("debug", await api.serverSwitch("debug", signal), { enabled, hours });
    expect((await failure(set(true, 73))).status).toBe(422);
    expect((await failure(set(true, null))).status).toBe(422);
    expect(await set(true, 72)).toMatchObject({ enabled: true });
    expect(await set(false, null)).toMatchObject({ enabled: false, until: null });
  });
});

describe("lists and errors", () => {
  it("pages the lists", async () => {
    await signIn("admin");
    const first = await api.zones("", null, signal);
    expect(first.items).toHaveLength(100);
    const second = await api.zones("", first.next_cursor, signal);
    expect(second.next_cursor).toBeNull();
    expect(second.items.length).toBeGreaterThan(0);
  });

  it("answers 404 for what does not exist", async () => {
    await signIn("admin");
    for (const path of ["/none", "/zones/example.net/none", "/users/none", "/tokens/none"]) {
      const method = path.startsWith("/tokens") ? "DELETE" : "GET";
      expect((await transport(`/api/v1${path}`, { method, headers: fromInterface })).status).toBe(
        404,
      );
    }
  });

  it("fails when the prototype controls ask for it", async () => {
    await signIn("admin");
    scenario.set({ responses: "failing" });
    expect((await failure(api.zones("", null, signal))).status).toBe(503);
  });

  it("answers 409 log_unavailable and 400 malformed_request for query log entries", async () => {
    await signIn("admin");
    expect((await failure(api.queryLogEntries("bad..zone", null, signal))).status).toBe(400);
    scenario.set({ queryLogUnavailable: true });
    const err = await failure(api.queryLogEntries("", null, signal));
    expect([err.status, err.code]).toEqual([409, "log_unavailable"]);
  });
});
