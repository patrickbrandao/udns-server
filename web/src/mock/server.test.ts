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

  it("validates strict UTC expires_at, transfer ACL rules, timer bounds, and TSIG key scope in the mock API", async () => {
    await signIn("admin");

    // D-09: Reject non-Z offset, > 40 chars, and 0001-01-01T00:00:00Z on batch expires_at.
    for (const bad of [
      "2027-01-01T00:00:00+02:00",
      `2027-01-01T00:00:00.${"0".repeat(25)}Z`,
      "0001-01-01T00:00:00Z",
    ]) {
      const err = await failure(
        api.saveBatch("example.net", [
          {
            op: "put",
            name: "exp",
            type: "A",
            ttl: 300,
            records: ["192.0.2.9"],
            version: null,
            expires_at: bad,
          },
        ]),
      );
      expect(err.status).toBe(422);
      expect(err.problem.errors?.[0]?.field).toBe("expires_at");
    }

    const zone = await api.zone("example.net", signal);
    // D-11: Empty allow_transfer / allow_notify rules rejected with 422.
    expect(
      (await failure(api.setZoneTransfer(zone, { transfer: { allow_transfer: [{}] } }))).status,
    ).toBe(422);
    expect(
      (await failure(api.setZoneTransfer(zone, { transfer: { allow_notify: [{}] } }))).status,
    ).toBe(422);

    // D-06: minimum_refresh > max_refresh rejected with 422.
    expect(
      (
        await failure(
          api.setZoneTransfer(zone, { transfer: { minimum_refresh: 300, max_refresh: 100 } }),
        )
      ).status,
    ).toBe(422);

    // D-11: TSIG scope rejects unknown key, acme_only key, and key with F11 rules; accepts plain zone key.
    await api.createTsigKey("example.net", {
      name: "ruled",
      algorithm: "hmac-sha256",
      acme_only: false,
      acme_name: null,
      rules: [{ pattern: "home.example.net", types: ["A"] }],
      expires_at: null,
    });
    for (const badKey of ["missing.example.net", "certbot-web1.example.net", "ruled.example.net"]) {
      const err = await failure(
        api.setZoneTransfer(zone, {
          transfer: { allow_transfer: [{ tsig_key_names: [badKey] }] },
        }),
      );
      expect(err.status).toBe(422);
    }
    const ok = await api.setZoneTransfer(zone, {
      transfer: { allow_transfer: [{ tsig_key_names: ["dhcp-updates.example.net"] }] },
    });
    expect(ok.transfer?.allow_transfer?.[0]?.tsig_key_names).toEqual(["dhcp-updates.example.net"]);
  });

  it("canonically orders A/AAAA records by IP bytes and aligns weights on POST /batches and PUT /rrsets (D3-01)", async () => {
    await signIn("editor");

    // 1. POST /batches: IPv4 numeric byte order (192.0.2.2 < 192.0.2.9 < 192.0.2.10) + IPv6 expanded vs abbreviated.
    const batchRes = await api.saveBatch("example.net", [
      {
        op: "put",
        name: "wrr4",
        type: "A",
        ttl: 300,
        records: ["192.0.2.10", "192.0.2.2", "192.0.2.9"],
        version: null,
        weights: [50, 20, 30],
      },
      {
        op: "put",
        name: "wrr6",
        type: "AAAA",
        ttl: 300,
        records: ["2001:db8::2", "2001:0db8::1"],
        version: null,
        weights: [80, 20],
      },
    ]);
    expect(batchRes.changes[0]?.after?.records).toEqual(["192.0.2.2", "192.0.2.9", "192.0.2.10"]);
    expect(batchRes.changes[1]?.after?.records).toEqual(["2001:db8::1", "2001:db8::2"]);

    const stored4 = await readSet("wrr4", "A");
    expect(stored4.records).toEqual(["192.0.2.2", "192.0.2.9", "192.0.2.10"]);
    expect(stored4.weights).toEqual([20, 30, 50]);

    const stored6 = await readSet("wrr6", "AAAA");
    expect(stored6.records).toEqual(["2001:db8::1", "2001:db8::2"]);
    expect(stored6.weights).toEqual([20, 80]);

    // Canonical IPv6 duplicate spellings are refused with 422.
    const dup6 = await failure(
      api.saveBatch("example.net", [
        {
          op: "put",
          name: "dup6",
          type: "AAAA",
          ttl: 300,
          records: ["2001:db8::1", "2001:0db8::1"],
          version: null,
        },
      ]),
    );
    expect(dup6.status).toBe(422);

    // 2. PUT /zones/{zone}/rrsets/{name}/{type} + GET single RRset mirror canonical sort and AlignWeights.
    const putResp = await transport("/api/v1/zones/example.net/rrsets/putwrr/A", {
      method: "PUT",
      headers: { ...fromInterface, "If-None-Match": "*", "Content-Type": "application/json" },
      body: JSON.stringify({
        ttl: 120,
        records: ["192.0.2.9", "192.0.2.2"],
        weights: [90, 10],
      }),
    });
    expect(putResp.status).toBe(200);
    const putBody = (await putResp.json()) as {
      batch: string | null;
      changes: { after: { records: string[] } | null }[];
    };
    expect(putBody.batch).not.toBeNull();
    expect(putBody.changes[0]?.after?.records).toEqual(["192.0.2.2", "192.0.2.9"]);

    const getResp = await transport("/api/v1/zones/example.net/rrsets/putwrr/A", {});
    expect(getResp.status).toBe(200);
    const getBody = (await getResp.json()) as {
      records: string[];
      weights?: number[];
      version: string;
    };
    expect(getBody.records).toEqual(["192.0.2.2", "192.0.2.9"]);
    expect(getBody.weights).toEqual([10, 90]);

    // PUT AAAA with expanded form also canonicalizes and realigns weights.
    const put6 = await transport("/api/v1/zones/example.net/rrsets/putwrr6/AAAA", {
      method: "PUT",
      headers: { ...fromInterface, "If-None-Match": "*", "Content-Type": "application/json" },
      body: JSON.stringify({
        ttl: 120,
        records: ["2001:db8::10", "2001:0db8::2"],
        weights: [70, 30],
      }),
    });
    expect(put6.status).toBe(200);
    const get6 = (await (
      await transport("/api/v1/zones/example.net/rrsets/putwrr6/AAAA", {})
    ).json()) as { records: string[]; weights?: number[] };
    expect(get6.records).toEqual(["2001:db8::2", "2001:db8::10"]);
    expect(get6.weights).toEqual([30, 70]);
  });

  it("refuses resync (422) and returns NotifyResult.error on disabled zones (D5-01)", async () => {
    await signIn("admin");

    const primGet = (await (await transport("/api/v1/zones/example.net", {})).json()) as {
      version: string;
    };
    const disPrim = await transport("/api/v1/zones/example.net/options", {
      method: "PUT",
      headers: {
        ...fromInterface,
        "If-Match": `"${primGet.version}"`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ disabled: true }),
    });
    expect(disPrim.status).toBe(200);

    const notifyResp = await transport("/api/v1/zones/example.net/notify", {
      method: "POST",
      headers: { ...fromInterface },
    });
    expect(notifyResp.status).toBe(200);
    const notifyBody = (await notifyResp.json()) as {
      sent: number;
      error?: string;
    };
    expect(notifyBody.sent).toBe(0);
    expect(notifyBody.error).toBe("zone example.net. is disabled");

    const createSec = await transport("/api/v1/zones", {
      method: "POST",
      headers: { ...fromInterface, "Content-Type": "application/json" },
      body: JSON.stringify({
        names: ["sec-mock110.example"],
        kind: "secondary",
        transfer: {
          primaries: [{ address: "198.51.100.10", port: 53, transport: "tcp" }],
        },
      }),
    });
    expect(createSec.status).toBe(201);
    const secGet = (await (await transport("/api/v1/zones/sec-mock110.example", {})).json()) as {
      version: string;
    };
    const disSec = await transport("/api/v1/zones/sec-mock110.example/options", {
      method: "PUT",
      headers: {
        ...fromInterface,
        "If-Match": `"${secGet.version}"`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ disabled: true }),
    });
    expect(disSec.status).toBe(200);

    const resyncResp = await transport("/api/v1/zones/sec-mock110.example/resync", {
      method: "POST",
      headers: { ...fromInterface },
    });
    expect(resyncResp.status).toBe(422);
    const resyncBody = (await resyncResp.json()) as { code: string };
    expect(resyncBody.code).toBe("invalid_request");
  });

  it("enforces configurable reauth_required, admin-only TLS/system routes, and token key-scope restrictions (F20/F23)", async () => {
    await signIn("admin");
    // Under F23 default policy (require_reauth_for_download=false), TLS export works directly,
    // while rotate-master-key still requires recent password confirmation.
    const defaultExport = await transport("/api/v1/keys/tls/export", {
      method: "POST",
      headers: { ...fromInterface, "Content-Type": "application/json" },
      body: JSON.stringify({ target: "tls", format: "pkcs8_pem" }),
    });
    expect(defaultExport.status).toBe(200);
    expect(defaultExport.headers.get("Cache-Control")).toBe("no-store");

    const masterNoReauth = await transport("/api/v1/keys/system/rotate-master-key", {
      method: "POST",
      headers: { ...fromInterface, "Content-Type": "application/json" },
      body: JSON.stringify({ confirm: true, force: true }),
    });
    expect(masterNoReauth.status).toBe(403);
    expect(((await masterNoReauth.json()) as { code: string }).code).toBe("reauth_required");

    // Under hardened policy (require_reauth_for_download=true), export fails with 403 reauth_required.
    simulation.setPolicy({ require_reauth_for_download: true });
    const noReauth = await transport("/api/v1/keys/tls/export", {
      method: "POST",
      headers: { ...fromInterface, "Content-Type": "application/json" },
      body: JSON.stringify({ target: "tls", format: "pkcs8_pem" }),
    });
    expect(noReauth.status).toBe(403);
    expect(((await noReauth.json()) as { code: string }).code).toBe("reauth_required");

    // Reauthenticate with valid password enables export and master-key rotation.
    const reauth = await transport("/api/v1/session/reauthenticate", {
      method: "POST",
      headers: { ...fromInterface, "Content-Type": "application/json" },
      body: JSON.stringify({ password: simulatedPassword }),
    });
    expect(reauth.status).toBe(200);

    const exportedTls = await transport("/api/v1/keys/tls/export", {
      method: "POST",
      headers: { ...fromInterface, "Content-Type": "application/json" },
      body: JSON.stringify({ target: "tls", format: "pkcs8_pem" }),
    });
    expect(exportedTls.status).toBe(200);
    expect(exportedTls.headers.get("Cache-Control")).toBe("no-store");

    // Token creation rejects manage_keys combined with acme_only.
    const badTok = await transport("/api/v1/tokens", {
      method: "POST",
      headers: { ...fromInterface, "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "bad-key-token",
        role: "editor",
        zones: ["example.net"],
        acme_only: true,
        acme_name: null,
        manage_keys: true,
        expires_at: null,
      }),
    });
    expect(badTok.status).toBe(422);

    // Non-admin viewer cannot read /keys/tls or /keys/system and gets tls:null, system:null, tsig.accessible:false on /keys.
    await signIn("viewer");
    const summaryResp = await transport("/api/v1/keys", {});
    expect(summaryResp.status).toBe(200);
    const summary = (await summaryResp.json()) as {
      tls: unknown;
      system: unknown;
      tsig: { accessible: boolean };
    };
    expect(summary.tls).toBeNull();
    expect(summary.system).toBeNull();
    expect(summary.tsig.accessible).toBe(false);

    expect((await transport("/api/v1/keys/tls", {})).status).toBe(403);
    expect((await transport("/api/v1/keys/system", {})).status).toBe(403);
  });

  it("supports F21 $GENERATE routes, dry_run 5+5 samples, lookup precedence, 412 conflicts, BIND generate_mode, and Auto-PTR on DNSSEC zones", async () => {
    await signIn("admin");

    // 1. List rules on reverse zone and forward zone (inherited paired rule).
    const revListResp = await transport("/api/v1/zones/2.0.192.in-addr.arpa/generate", {});
    expect(revListResp.status).toBe(200);
    const revList = (await revListResp.json()) as {
      items: { id: string; linked_pair: boolean; linked_zone: string | null }[];
    };
    expect(revList.items.some((r) => r.id === "gen-rev-1" && r.linked_pair)).toBe(true);

    // 2. Dry-run create returns 5 first + 5 last samples on both primary and paired zones without persisting.
    const dryResp = await transport("/api/v1/zones/2.0.192.in-addr.arpa/generate?dry_run=true", {
      method: "POST",
      headers: { ...fromInterface, "Content-Type": "application/json" },
      body: JSON.stringify({
        directive: "$GENERATE 1-20 $ 3600 IN PTR dyn-$.example.net.",
        linked_pair: true,
        linked_zone: "example.net",
      }),
    });
    expect(dryResp.status).toBe(200);
    const dry = (await dryResp.json()) as {
      dry_run: boolean;
      samples: { position: string }[];
      paired_samples: { position: string }[];
    };
    expect(dry.dry_run).toBe(true);
    expect(dry.samples.filter((s) => s.position === "first")).toHaveLength(5);
    expect(dry.samples.filter((s) => s.position === "last")).toHaveLength(5);
    expect(dry.paired_samples.filter((s) => s.position === "first")).toHaveLength(5);
    expect(dry.paired_samples.filter((s) => s.position === "last")).toHaveLength(5);

    // 3. Preview simulates explicit override vs $GENERATE vs paired override suppression.
    const genPrev = await transport("/api/v1/zones/2.0.192.in-addr.arpa/generate/preview", {
      method: "POST",
      headers: { ...fromInterface, "Content-Type": "application/json" },
      body: JSON.stringify({ ip: "192.0.2.42" }),
    });
    expect(genPrev.status).toBe(200);
    const genPrevBody = (await genPrev.json()) as {
      source: string;
      rrsets: { records: string[] }[];
      paired_preview: { zone: string; source: string; qname: string } | null;
    };
    expect(genPrevBody.source).toBe("generate");
    expect(genPrevBody.rrsets[0]?.records[0]).toBe("host-42.example.net.");
    expect(genPrevBody.paired_preview?.zone).toBe("example.net");
    expect(genPrevBody.paired_preview?.qname).toBe("host-42.example.net");

    // IP 192.0.2.10 has explicit PTR www.example.net. -> explicit override wins, paired host-10 is suppressed.
    const expPrev = await transport("/api/v1/zones/2.0.192.in-addr.arpa/generate/preview", {
      method: "POST",
      headers: { ...fromInterface, "Content-Type": "application/json" },
      body: JSON.stringify({ ip: "192.0.2.10" }),
    });
    expect(expPrev.status).toBe(200);
    const expBody = (await expPrev.json()) as { source: string; override_active: boolean };
    expect(expBody.source).toBe("explicit");
    expect(expBody.override_active).toBe(true);

    const suppressedPrev = await transport("/api/v1/zones/example.net/generate/preview", {
      method: "POST",
      headers: { ...fromInterface, "Content-Type": "application/json" },
      body: JSON.stringify({ qname: "host-10", type: "A" }),
    });
    expect(suppressedPrev.status).toBe(200);
    const suppressedBody = (await suppressedPrev.json()) as {
      source: string;
      paired_override_suppressed: boolean;
    };
    expect(suppressedBody.source).toBe("nxdomain");
    expect(suppressedBody.paired_override_suppressed).toBe(true);

    // 4. Create, 412 conflict update, and delete on example.net.
    const createdResp = await transport("/api/v1/zones/example.net/generate", {
      method: "POST",
      headers: { ...fromInterface, "Content-Type": "application/json" },
      body: JSON.stringify({
        mode: "cidr",
        cidr: "198.51.100.0/24",
        type: "A",
        ttl: 300,
        template: "node-{ip-dash}.example.net.",
        separator: "-",
      }),
    });
    expect(createdResp.status).toBe(200);
    const created = (await createdResp.json()) as { rule: { id: string; version: string } };

    const conflictResp = await transport(`/api/v1/zones/example.net/generate/${created.rule.id}`, {
      method: "PUT",
      headers: {
        ...fromInterface,
        "Content-Type": "application/json",
        "If-Match": '"wrong-version"',
      },
      body: JSON.stringify({
        mode: "cidr",
        cidr: "198.51.100.0/24",
        type: "A",
        ttl: 600,
        template: "node-{ip-dash}.example.net.",
      }),
    });
    expect(conflictResp.status).toBe(412);
    expect(((await conflictResp.json()) as { current: { id: string } }).current.id).toBe(
      created.rule.id,
    );

    const delResp = await transport(`/api/v1/zones/example.net/generate/${created.rule.id}`, {
      method: "DELETE",
      headers: { ...fromInterface, "If-Match": `"${created.rule.version}"` },
    });
    expect(delResp.status).toBe(204);

    // 5. BIND import supports generate_mode dynamic and expand.
    const impDyn = await transport("/api/v1/zones/example.org/import?dry_run=true", {
      method: "POST",
      headers: { ...fromInterface, "Content-Type": "application/json" },
      body: JSON.stringify({
        format: "bind",
        generate_mode: "dynamic",
        content: "$GENERATE 1-3 web-$ 300 IN A 192.0.2.$\n",
      }),
    });
    expect(impDyn.status).toBe(200);
    expect((await impDyn.json()) as { imported: number; generate_rules: number }).toMatchObject({
      imported: 0,
      generate_rules: 1,
    });

    const impExp = await transport("/api/v1/zones/example.org/import?dry_run=true", {
      method: "POST",
      headers: { ...fromInterface, "Content-Type": "application/json" },
      body: JSON.stringify({
        format: "bind",
        generate_mode: "expand",
        content: "$GENERATE 1-3 web-$ 300 IN A 192.0.2.$\n",
      }),
    });
    expect(impExp.status).toBe(200);
    expect((await impExp.json()) as { imported: number; generate_rules: number }).toMatchObject({
      imported: 3,
      generate_rules: 0,
    });

    // 6. Auto-PTR is allowed on DNSSEC-signed reverse zones (D-0072) and emits RFC 4470 warning for NSEC3.
    const dnssecCur = (await (
      await transport("/api/v1/zones/2.0.192.in-addr.arpa/dnssec", {})
    ).json()) as {
      version: string;
    };
    expect(
      (
        await transport("/api/v1/zones/2.0.192.in-addr.arpa/dnssec/enable", {
          method: "POST",
          headers: {
            ...fromInterface,
            "Content-Type": "application/json",
            "If-Match": `"${dnssecCur.version}"`,
          },
          body: JSON.stringify({ denial: "nsec3" }),
        })
      ).status,
    ).toBe(200);
    const revZone = (await (await transport("/api/v1/zones/2.0.192.in-addr.arpa", {})).json()) as {
      version: string;
    };
    const autoPtrResp = await transport("/api/v1/zones/2.0.192.in-addr.arpa/options", {
      method: "PUT",
      headers: {
        ...fromInterface,
        "Content-Type": "application/json",
        "If-Match": `"${revZone.version}"`,
      },
      body: JSON.stringify({
        auto_ptr: { enabled: true, suffix: "isp.example.net", ttl: 3600 },
      }),
    });
    expect(autoPtrResp.status).toBe(200);
    const revAfter = (await autoPtrResp.json()) as {
      auto_ptr: { enabled: boolean } | null;
      generate_warnings?: { code: string }[];
    };
    expect(revAfter.auto_ptr?.enabled).toBe(true);
    expect(
      revAfter.generate_warnings?.some((w) => w.code === "generate_dnssec_nsec3_white_lies"),
    ).toBe(true);

    // 7. Cross-tenant isolation (D-0067): viewer on example.net cannot see 2.0.192.in-addr.arpa source_zone.
    await signIn("viewer");
    const viewerList = (await (
      await transport("/api/v1/zones/example.net/generate", {})
    ).json()) as {
      items: { id: string; inherited_pair: boolean; source_zone: string | null }[];
    };
    const inherited = viewerList.items.find((r) => r.inherited_pair);
    expect(inherited?.source_zone).toBeNull();
    expect(inherited?.id).toMatch(/^paired-/);
  });
});
