import { beforeEach, describe, expect, it, vi } from "vitest";
import { scenario } from "../mock/scenario";
import { simulatedPassword, syntheticPem } from "../mock/state";
import { untrusted } from "../untrusted";
import { api, ApiError, type ServerSwitchName } from "./client";
import {
  isDomainTree,
  isGeneratePreviewResult,
  isGenerateRule,
  isGenerateRuleCreateResult,
  isGenerateRuleList,
  isGroupTree,
  isSearchRecordsPage,
  isZonesCompact,
  isZoneTree,
} from "./shapes";
import * as transportModule from "./transport";
import type { NewToken } from "./types";

const signal = new AbortController().signal;
const zone = "example.net";
const newToken: NewToken = {
  name: "x",
  role: "viewer",
  zones: [zone],
  acme_only: false,
  acme_name: null,
  expires_at: null,
};

const first = <T>({ items }: { items: T[] }): T => {
  if (items[0] === undefined) throw new Error("an empty list");
  return items[0];
};
const www = async () => {
  const { items } = await api.rrsets(zone, { search: "www", type: "AAAA" }, null, signal);
  return first({ items });
};
const lastBatch = async () => first(await api.history(zone, "", null, signal)).id;

async function turnOn(name: ServerSwitchName) {
  const current = await api.serverSwitch(name, signal);
  await api.setServerSwitch(name, current, { enabled: true, hours: 1 });
}

/** Every operation that answers with something, and what has to be read before it. */
const operations: Record<string, () => Promise<() => Promise<unknown>>> = {
  login: () => Promise.resolve(() => api.login("admin", simulatedPassword)),
  reauthenticate: () => Promise.resolve(() => api.reauthenticate(simulatedPassword)),
  me: () => Promise.resolve(() => api.me(signal)),
  changePassword: () =>
    Promise.resolve(() =>
      api.changePassword({
        current_password: simulatedPassword,
        new_password: "a long phrase of mine",
      }),
    ),
  status: async () => {
    await turnOn("debug");
    await turnOn("query-log");
    scenario.set({ warning: true });
    return () => api.status(signal);
  },
  zones: () => Promise.resolve(() => api.zones("", null, signal)),
  listZones: () => Promise.resolve(() => api.listZones({ page: 1, perPage: 25 }, signal)),
  listZonesCompact: () =>
    Promise.resolve(() => api.listZonesCompact({ page: 1, perPage: 25 }, signal)),
  zonesLogging: async () => {
    await api.setZoneQueryLog(await api.zone(zone, signal), { enabled: true, hours: 24 });
    return () => api.zonesLogging(null, signal);
  },
  zone: () => Promise.resolve(() => api.zone("example.com", signal)),
  createZones: () =>
    Promise.resolve(() =>
      api.createZones({
        names: ["new.example"],
        nameservers: ["ns1.example.net."],
        contact: "hostmaster.example.net.",
      }),
    ),
  rrsets: () => Promise.resolve(() => api.rrsets(zone, {}, null, signal)),
  listRRsets: () =>
    Promise.resolve(() => api.listRRsets(zone, {}, { page: 1, perPage: 25 }, signal)),
  getDomainTree: () => Promise.resolve(() => api.getDomainTree(signal)),
  getZoneTree: () => Promise.resolve(() => api.getZoneTree(zone, { depth: 1 }, signal)),
  getGroupTree: () => Promise.resolve(() => api.getGroupTree("std-site-01", {}, signal)),
  searchRecords: () => Promise.resolve(() => api.searchRecords({ q: "www.example.net" }, signal)),
  getRRset: () => Promise.resolve(() => api.getRRset(zone, "www", "AAAA", undefined, signal)),
  putRRset: async () => {
    const { version } = await www();
    return () => api.putRRset(zone, "www", "AAAA", { ttl: 60, records: ["2001:db8::9"] }, version);
  },
  listRecordGroups: () => Promise.resolve(() => api.listRecordGroups("", null, signal)),
  getRecordGroup: () => Promise.resolve(() => api.getRecordGroup("std-site-01", signal)),
  createRecordGroup: () =>
    Promise.resolve(() =>
      api.createRecordGroup({
        name: "shape-group",
        description: "Test group",
        allow_apex_ns: false,
        disabled: false,
      }),
    ),
  updateRecordGroup: async () => {
    const group = await api.getRecordGroup("std-site-01", signal);
    return () => api.updateRecordGroup(group, { description: "Updated" });
  },
  listGroupRRsets: () =>
    Promise.resolve(() => api.listGroupRRsets("std-site-01", {}, null, signal)),
  putGroupRRset: () =>
    Promise.resolve(() =>
      api.putGroupRRset("std-site-01", "cdn", "A", { ttl: 300, records: ["192.0.2.77"] }, null),
    ),
  applyGroupBatch: () =>
    Promise.resolve(() =>
      api.applyGroupBatch(
        "std-site-01",
        [{ op: "put", name: "cdn", type: "A", version: null, ttl: 300, records: ["192.0.2.77"] }],
        { dryRun: true, signal },
      ),
    ),
  listGroupZones: () => Promise.resolve(() => api.listGroupZones("std-site-01", null, signal)),
  attachRecordGroup: () =>
    Promise.resolve(() =>
      api.attachRecordGroup("mail-common", { targets: [{ zone: "example.net" }] }),
    ),
  detachRecordGroup: () =>
    Promise.resolve(() =>
      api.detachRecordGroup("std-site-01", {
        targets: [{ zone: "shop.example.com" }],
        materialize: false,
      }),
    ),
  listGroupHistory: () =>
    Promise.resolve(() => api.listGroupHistory("std-site-01", "", null, signal)),
  restoreGroup: async () => {
    const { items } = await api.listGroupHistory("std-site-01", "", null, signal);
    const batch = items[0]?.id ?? "";
    return () =>
      api.restoreGroup("std-site-01", { scope: "batch", batch }, { dryRun: true, signal });
  },
  listViews: () => Promise.resolve(() => api.listViews(zone, signal)),
  getView: () => Promise.resolve(() => api.getView(zone, "internal", signal)),
  createView: () =>
    Promise.resolve(() =>
      api.createView(zone, {
        name: "br",
        priority: 20,
        networks: ["198.51.100.0/24"],
        countries: ["BR"],
      }),
    ),
  updateView: async () => {
    const view = await api.getView(zone, "internal", signal);
    return () =>
      api.updateView(zone, view, {
        priority: 15,
        networks: ["192.0.2.0/24"],
        countries: ["US"],
      });
  },
  listGenerateRules: () => Promise.resolve(() => api.listGenerateRules(zone, undefined, signal)),
  createGenerateRule: () =>
    Promise.resolve(() =>
      api.createGenerateRule(
        zone,
        {
          mode: "range",
          start: 1,
          stop: 10,
          step: 1,
          lhs: "shape-$",
          ttl: 300,
          type: "A",
          rhs: "192.0.2.$",
        },
        { dryRun: true, signal },
      ),
    ),
  updateGenerateRule: async () => {
    const { items } = await api.listGenerateRules(zone, undefined, signal);
    const own = items.find((r) => !r.inherited_pair);
    if (own === undefined) throw new Error("no own generate rule");
    return () =>
      api.updateGenerateRule(
        zone,
        own.id,
        {
          mode: "range",
          start: 1,
          stop: 20,
          step: 1,
          lhs: "app-$",
          ttl: 300,
          type: "CNAME",
          rhs: "lb.example.net.",
        },
        own.version ?? "",
      );
  },
  previewGenerateRule: () =>
    Promise.resolve(() =>
      api.previewGenerateRule(zone, { qname: "host-42.example.net" }, undefined, signal),
    ),
  planBatch: async () => {
    const { version } = await www();
    const change = { op: "put", name: "www", type: "AAAA", version } as const;
    return () => api.planBatch(zone, [{ ...change, ttl: 60, records: ["2001:db8::9"] }], signal);
  },
  saveBatch: async () => {
    const { version } = await www();
    const change = { op: "put", name: "www", type: "AAAA", version } as const;
    return () => api.saveBatch(zone, [{ ...change, ttl: 60, records: ["2001:db8::9"] }]);
  },
  history: () => Promise.resolve(() => api.history(zone, "", null, signal)),
  planRestore: async () => {
    const { items } = await api.history(zone, "", null, signal);
    const batch = items.at(-2)?.id ?? "";
    return () => api.planRestore(zone, { scope: "instant", batch }, signal);
  },
  restore: async () => {
    const target = { scope: "batch", batch: await lastBatch() } as const;
    const { content_version } = await api.planRestore(zone, target, signal);
    return () => api.restore(zone, target, content_version);
  },
  dnssec: () => Promise.resolve(() => api.dnssec("example.org", signal)),
  dnssecAction: async () => {
    const { version } = await api.dnssec("example.org", signal);
    return () => api.dnssecAction("example.org", "confirm-ds", version);
  },
  importDnssecKey: async () => {
    const current = await api.dnssec("shop.example.com", signal);
    return () =>
      api.importDnssecKey("shop.example.com", current.version, {
        private_key: syntheticPem(["PRIVATE", "KEY"], "MIIBshapeImportSampleKeyPayload=="),
        mode: "import",
        denial: "nsec3",
      });
  },
  exportDnssecKey: async () => {
    await api.reauthenticate(simulatedPassword);
    const current = await api.dnssec(zone, signal);
    const key = current.keys[0];
    if (key === undefined) throw new Error("no dnssec key");
    return () =>
      api.exportDnssecKey(zone, key.id, {
        format: "pkcs8_encrypted_pem",
        passphrase: "shape-test-passphrase-123",
      });
  },
  setZoneQueryLog: async () => {
    const read = await api.zone(zone, signal);
    return () => api.setZoneQueryLog(read, { enabled: true, hours: 24 });
  },
  setZoneEcs: async () => {
    const read = await api.zone(zone, signal);
    return () => api.setZoneEcs(read, { enabled: true });
  },
  setZoneOptions: async () => {
    const read = await api.zone(zone, signal);
    return () => api.setZoneOptions(read, { confine_to_zone: true, report_channel: null });
  },
  importZone: () =>
    Promise.resolve(() =>
      api.importZone(zone, { format: "bind", content: "imp 300 IN A 192.0.2.99\n" }, true),
    ),
  cloneZone: () => Promise.resolve(() => api.cloneZone(zone, "clone-shape.example")),
  setZoneTransfer: async () => {
    const read = await api.zone(zone, signal);
    return () => api.setZoneTransfer(read, { transfer: null });
  },
  transferStatus: () => Promise.resolve(() => api.transferStatus(zone, signal)),
  resyncZone: async () => {
    await api.createZones({
      names: ["sec-shape.example"],
      kind: "secondary",
      transfer: { primaries: [{ address: "192.0.2.10", transport: "tcp" }] },
    });
    return () => api.resyncZone("sec-shape.example");
  },
  notifyZone: () => Promise.resolve(() => api.notifyZone(zone)),
  catalogMembers: async () => {
    await api.createZones({
      names: ["cat-shape.example"],
      kind: "catalog",
      nameservers: ["ns1.example.net."],
      contact: "hostmaster.example.net.",
    });
    return () => api.catalogMembers("cat-shape.example", signal);
  },
  addCatalogMember: async () => {
    const { items } = await api.createZones({
      names: ["cat-add-shape.example"],
      kind: "catalog",
      nameservers: ["ns1.example.net."],
      contact: "hostmaster.example.net.",
    });
    const catZone = items[0];
    if (catZone === undefined) throw new Error("catalog zone not created");
    return () => api.addCatalogMember(catZone, { zone: "m.example" });
  },
  tsigKeys: () => Promise.resolve(() => api.tsigKeys(zone, null, signal)),
  createTsigKey: () =>
    Promise.resolve(() =>
      api.createTsigKey(zone, {
        name: "x",
        algorithm: "hmac-sha256",
        acme_only: true,
        acme_name: "www.example.net",
        expires_at: null,
      }),
    ),
  updateTsigKey: async () => {
    const key = first(await api.tsigKeys(zone, null, signal));
    return () =>
      api.updateTsigKey(zone, key, {
        acme_only: false,
        acme_name: null,
        expires_at: null,
      });
  },
  rotateTsigKey: async () => {
    const key = first(await api.tsigKeys(zone, null, signal));
    return () => api.rotateTsigKey(zone, key, { secret: null });
  },
  exportTsigKey: async () => {
    await api.reauthenticate(simulatedPassword);
    const key = first(await api.tsigKeys(zone, null, signal));
    return () => api.exportTsigKey(zone, key.id, { format: "base64" });
  },
  keysSummary: () => Promise.resolve(() => api.keysSummary(signal)),
  allDnssecKeys: () => Promise.resolve(() => api.allDnssecKeys("", null, signal)),
  allTsigKeys: () => Promise.resolve(() => api.allTsigKeys("", null, signal)),
  tlsStatus: () => Promise.resolve(() => api.tlsStatus(signal)),
  installTlsCertificate: () =>
    Promise.resolve(() =>
      api.installTlsCertificate({
        cert_pem: syntheticPem(["CERTIFICATE"], "MIIBshapeCertPayload=="),
        key_pem: syntheticPem(["PRIVATE", "KEY"], "MIIBshapeTlsKeyPayload=="),
      }),
    ),
  generateTlsCsr: () =>
    Promise.resolve(() =>
      api.generateTlsCsr({
        common_name: "ns1.example.net",
        sans: ["ns1.example.net"],
        key_algorithm: "ecdsa-p256",
      }),
    ),
  exportTlsKey: async () => {
    await api.reauthenticate(simulatedPassword);
    return () =>
      api.exportTlsKey({
        target: "tls",
        format: "pkcs8_encrypted_pem",
        passphrase: "shape-tls-passphrase-123",
      });
  },
  renewAcmeCertificate: () => Promise.resolve(() => api.renewAcmeCertificate()),
  rollAcmeAccountKey: () => Promise.resolve(() => api.rollAcmeAccountKey()),
  systemKeysStatus: () => Promise.resolve(() => api.systemKeysStatus(signal)),
  generateSystemSecret: () => Promise.resolve(() => api.generateSystemSecret()),
  rotateMasterKey: async () => {
    await api.reauthenticate(simulatedPassword);
    return () => api.rotateMasterKey({ confirm: true, force: true });
  },
  tokens: async () => {
    await api.createToken(newToken);
    return () => api.tokens(null, signal);
  },
  createToken: () => Promise.resolve(() => api.createToken(newToken)),
  users: () => Promise.resolve(() => api.users(null, signal)),
  user: () => Promise.resolve(() => api.user("editor", signal)),
  createUser: () =>
    Promise.resolve(() =>
      api.createUser({
        username: "grace",
        email: null,
        administrator: false,
        password: "a temporary phrase",
      }),
    ),
  updateUser: async () => {
    const user = await api.user("editor", signal);
    return () => api.updateUser(user, { email: "x@example.net" });
  },
  permissions: () => Promise.resolve(() => api.permissions("editor", null, signal)),
  getPermission: () => Promise.resolve(() => api.getPermission("editor", "example.net", signal)),
  setPermission: () =>
    Promise.resolve(() => api.setPermission("viewer", "example.com", "editor", null)),
  listGroupPermissions: () =>
    Promise.resolve(() => api.listGroupPermissions("editor", null, signal)),
  getGroupPermission: () =>
    Promise.resolve(() => api.getGroupPermission("editor", "std-site-01", signal)),
  setGroupPermission: () =>
    Promise.resolve(() => api.setGroupPermission("viewer", "mail-common", "editor", null)),
  listTenants: () => Promise.resolve(() => api.listTenants(null, signal)),
  createTenant: () =>
    Promise.resolve(() =>
      api.createTenant({
        slug: "gamma",
        name: "Gamma Corp",
        description: "Test tenant",
        quotas: { max_zones: 5, max_rrsets: 100, max_record_groups: 5, max_views_per_zone: 4 },
        allowed_zone_suffixes: ["gamma.example"],
      }),
    ),
  getTenant: () => Promise.resolve(() => api.getTenant("acme", signal)),
  updateTenant: async () => {
    const t = await api.getTenant("acme", signal);
    return () => api.updateTenant(t, { name: "Acme Updated" });
  },
  listTenantMembers: () => Promise.resolve(() => api.listTenantMembers("acme", null, signal)),
  getTenantMember: () => Promise.resolve(() => api.getTenantMember("acme", "acme-viewer", signal)),
  setTenantMember: () =>
    Promise.resolve(() => api.setTenantMember("acme", "viewer", "tenant_viewer", null)),
  servers: () => Promise.resolve(() => api.servers(null, signal)),
  serverSwitch: () => Promise.resolve(() => api.serverSwitch("query-log", signal)),
  setServerSwitch: async () => {
    const current = await api.serverSwitch("debug", signal);
    return () => api.setServerSwitch("debug", current, { enabled: true, hours: 1 });
  },
  queryLogEntries: () => Promise.resolve(() => api.queryLogEntries("", null, signal)),
  audit: () => Promise.resolve(() => api.audit("", null, signal)),
  accessLog: () => Promise.resolve(() => api.accessLog("", null, signal)),
  zoneCertificate: () => Promise.resolve(() => api.zoneCertificate(zone, signal)),
  listZoneCertificates: () => Promise.resolve(() => api.listZoneCertificates(zone, null, signal)),
  getZoneCertificate: () => Promise.resolve(() => api.getZoneCertificate(zone, "mx1", signal)),
  createRecordCertificate: () =>
    Promise.resolve(() =>
      api.createRecordCertificate(zone, { record_name: `shape.${zone}`, mode: "acme" }),
    ),
  configureZoneCertificate: async () => {
    const cur = await api.zoneCertificate(zone, signal);
    return () =>
      api.configureZoneCertificate(
        zone,
        "default",
        { enabled: true, dns01_enabled: true },
        cur.version,
      );
  },
  renewZoneCertificate: () => Promise.resolve(() => api.renewZoneCertificate(zone, "default")),
  revokeZoneCertificate: () =>
    Promise.resolve(() =>
      api.revokeZoneCertificate(zone, "default", { reason: "superseded", reissue: true }),
    ),
  uploadZoneCertificate: async () => {
    const cur = await api.zoneCertificate(zone, signal);
    return () =>
      api.uploadZoneCertificate(
        zone,
        "default",
        { cert_pem: syntheticPem(["CERTIFICATE"], "MIIBshapeUploadCert==") },
        cur.version,
      );
  },
  zoneCertificateBundle: () =>
    Promise.resolve(() => api.zoneCertificateBundle(zone, "default", { signal })),
  zoneCertificateHistory: () =>
    Promise.resolve(() => api.zoneCertificateHistory(zone, "default", null, signal)),
  zoneCertificateVersion: () =>
    Promise.resolve(() =>
      api.zoneCertificateVersion(zone, "default", 1, { includePrivate: true, signal }),
    ),
  allZoneCertificates: () => Promise.resolve(() => api.allZoneCertificates({}, null, signal)),
  zoneCertProfiles: () => Promise.resolve(() => api.zoneCertProfiles(signal)),
  rollZoneAcmeAccountKey: () =>
    Promise.resolve(() => api.rollZoneAcmeAccountKey("letsencrypt", {})),
  listZoneManagedKeys: () => Promise.resolve(() => api.listZoneManagedKeys(zone, null, signal)),
  allManagedKeys: () => Promise.resolve(() => api.allManagedKeys({}, null, signal)),
  createManagedKey: () =>
    Promise.resolve(() =>
      api.createManagedKey(zone, { key_id: "shape-key", algorithm: "ml-dsa-65" }),
    ),
  getManagedKey: () => Promise.resolve(() => api.getManagedKey(zone, "default", signal)),
  updateManagedKey: async () => {
    const cur = await api.getManagedKey(zone, "default", signal);
    return () => api.updateManagedKey(zone, "default", { rotate_on_renew: true }, cur.version);
  },
  rotateManagedKey: () =>
    Promise.resolve(() => api.rotateManagedKey(zone, "default", { reason: "shape" })),
  listManagedKeyVersions: () =>
    Promise.resolve(() => api.listManagedKeyVersions(zone, "default", null, signal)),
  getManagedKeyPrivate: () =>
    Promise.resolve(() => api.getManagedKeyPrivate(zone, "default", "latest", { signal })),
  exportManagedKey: () =>
    Promise.resolve(() => api.exportManagedKey(zone, "default", "latest", { format: "pkcs8_pem" })),
  generateManagedKeyCsr: () =>
    Promise.resolve(() =>
      api.generateManagedKeyCsr(zone, "default", { common_name: zone, sans: [zone] }),
    ),
};

/** The ones whose answer is empty. */
const silent: Record<string, () => Promise<() => Promise<unknown>>> = {
  logout: () => Promise.resolve(() => api.logout()),
  deleteZone: async () => {
    const read = await api.zone(zone, signal);
    return () => api.deleteZone(read);
  },
  deleteRecordGroup: async () => {
    const read = await api.getRecordGroup("mail-common", signal);
    return () => api.deleteRecordGroup(read);
  },
  deleteGroupRRset: async () => {
    const { items } = await api.listGroupRRsets("std-site-01", { search: "www" }, null, signal);
    const rr = first({ items });
    return () => api.deleteGroupRRset("std-site-01", rr.name, rr.type, rr.version);
  },
  deleteView: async () => {
    const view = await api.getView(zone, "internal", signal);
    return () => api.deleteView(zone, view);
  },
  deleteGenerateRule: async () => {
    const { items } = await api.listGenerateRules(zone, undefined, signal);
    const own = items.find((r) => !r.inherited_pair);
    if (own === undefined) throw new Error("no own generate rule");
    return () => api.deleteGenerateRule(zone, own.id, own.version);
  },
  deleteTsigKey: async () => {
    const key = first(await api.tsigKeys(zone, null, signal));
    return () => api.deleteTsigKey(zone, key);
  },
  cancelTlsCsr: () => Promise.resolve(() => api.cancelTlsCsr()),
  deleteCatalogMember: async () => {
    const { items } = await api.createZones({
      names: ["cat-del-shape.example"],
      kind: "catalog",
      nameservers: ["ns1.example.net."],
      contact: "hostmaster.example.net.",
    });
    const catZone = items[0];
    if (catZone === undefined) throw new Error("catalog zone not created");
    await api.addCatalogMember(catZone, { zone: "m.example" });
    const latest = await api.zone("cat-del-shape.example", signal);
    return () => api.deleteCatalogMember(latest, "m.example");
  },
  deleteToken: async () => {
    const { token } = await api.createToken(newToken);
    return () => api.deleteToken(token);
  },
  deleteUser: async () => {
    const user = await api.user("viewer", signal);
    return () => api.deleteUser(user);
  },
  deletePermission: async () => {
    const permission = first(await api.permissions("editor", null, signal));
    return () => api.deletePermission("editor", permission);
  },
  deleteGroupPermission: async () => {
    const gp = first(await api.listGroupPermissions("editor", null, signal));
    return () => api.deleteGroupPermission("editor", gp);
  },
  deleteTenant: async () => {
    const t = await api.getTenant("beta", signal);
    return () => api.deleteTenant(t, false);
  },
  deleteTenantMember: async () => {
    const m = await api.getTenantMember("acme", "acme-viewer", signal);
    return () => api.deleteTenantMember("acme", m);
  },
  retireServer: async () => {
    const { items } = await api.servers(null, signal);
    const server = items.find(({ self }) => !self);
    if (server === undefined) throw new Error("no other server");
    return () => api.retireServer(server);
  },
  deleteZoneCertificate: async () => {
    const cur = await api.getZoneCertificate(zone, "mx1", signal);
    return () => api.deleteZoneCertificate(zone, "mx1", { version: cur.version ?? null });
  },
  deleteManagedKey: async () => {
    const created = await api.createManagedKey(zone, { key_id: "del-shape", algorithm: "ed25519" });
    return () => api.deleteManagedKey(zone, "del-shape", created.version);
  },
};

/** Operations that answer with a non-JSON text media type. */
const plainText: Record<
  string,
  { media: string; sample: string; prepare: () => Promise<() => Promise<unknown>> }
> = {
  exportZone: {
    media: "text/plain; charset=utf-8",
    sample: "$ORIGIN example.net.\n",
    prepare: () => Promise.resolve(() => api.exportZone(zone, signal)),
  },
  exportQueries: {
    media: "application/x-ndjson; charset=utf-8",
    sample: '{"time":"2026-01-31T12:00:00Z"}\n',
    prepare: () => Promise.resolve(() => api.exportQueries({ format: "ndjson" }, signal)),
  },
  zoneCertificateFile: {
    media: "application/x-pem-file",
    sample: syntheticPem(["CERTIFICATE"], "MIIBshapeCertFile=="),
    prepare: () =>
      Promise.resolve(() => api.zoneCertificateFile(zone, "default", "cert.pem", { signal })),
  },
};

/** What the API answers with when it works, as it goes through the wire. */
async function answerOf(run: () => Promise<unknown>): Promise<unknown> {
  const { transport } = transportModule;
  let body: unknown;
  const spy = vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
    const response = await transport(path, init);
    body = await response.clone().json();
    return response;
  });
  await run();
  spy.mockRestore();
  return body;
}

/** The code of the error of an operation that gets this answer, or undefined when there is none. */
async function codeOf(run: () => Promise<unknown>, answer: Response) {
  vi.spyOn(transportModule, "transport").mockResolvedValue(answer);
  return run().then(
    () => undefined,
    (error: unknown) => (error instanceof ApiError ? error.code : error),
  );
}

/** An answer that the pages do not get, to a reading or to a change. */
const unread = /^foreign_answer$/;

type Step = string | number;

/** Every place of a value, with one item of each list: the others have the same form. */
function places(value: unknown, at: Step[] = []): Step[][] {
  if (typeof value !== "object" || value === null) return [at];
  const inside = Array.isArray(value)
    ? value.slice(0, 1).flatMap((item) => places(item, [...at, 0]))
    : Object.entries(value).flatMap(([key, item]) => places(item, [...at, key]));
  return at.length === 0 ? inside : [at, ...inside];
}

function at(value: unknown, path: Step[]): unknown {
  return path.reduce<unknown>((inner, step) => (inner as Record<Step, unknown>)[step], value);
}

/** A copy with another value in one place, or without it. */
function altered(value: unknown, path: Step[], other: unknown): unknown {
  const copy = structuredClone(value);
  const parent = at(copy, path.slice(0, -1)) as Record<Step, unknown>;
  parent[path.at(-1) ?? ""] = other;
  return copy;
}

const instant = /^\d{4}-\d\d-\d\dT/;

/** What `Date` takes for an instant in some browser, or is one only with a guess. */
const notInstants = [
  "x",
  "",
  "7",
  "2026-12-13",
  "2026-12-13T10:00:00",
  "2026-12-13T10:00Z",
  "2026-12-13 10:00:00Z",
  "2026-12-13T10:00:00+0300",
  "2026-12-13T10:00:00+24:00",
  "2026-12-13T10:00:00+03:60",
  "2026-12-13T10:00:00+03:75",
  "2026-12-13T10:00:00-03:99",
  "2026-12-13t10:00:00Z",
  "2026-12-13T10:00:00z",
  "2026-12-13T10:00:00.Z",
  "2026-12-13T24:00:00Z",
  "2026-12-13T10:00:60Z",
  "2026-13-01T10:00:00Z",
  "2026-00-10T10:00:00Z",
  "2026-04-31T10:00:00Z",
  "2026-02-29T10:00:00Z",
  "2100-02-29T10:00:00Z",
  "+002026-12-13T10:00:00Z",
  "Sun, 13 Dec 2026 10:00:00 GMT",
  " 2026-12-13T10:00:00Z",
  "2026-12-13T10:00:00Z\n",
];
const instants = [
  "2026-12-13T10:00:00Z",
  "2026-12-13T10:00:00.123456789Z",
  "2026-12-13T23:59:59-03:00",
  "2026-12-31T00:00:00+14:00",
  "2028-02-29T10:00:00Z",
  "2000-02-29T10:00:00Z",
  "0001-01-01T00:00:00Z",
];

/** Values that cannot be in the place of this one. */
function wrongOnes(value: unknown, path: Step[], root?: unknown): unknown[] {
  const key = path.at(-1);
  const full = path.join(".");
  const parent = path.length > 1 && root !== undefined ? at(root, path.slice(0, -1)) : root;
  const always = [undefined, {}, [null], true, 7, "x", [{}], null];
  if (key === "confine_to_zone") return [{}, [null], 7, "x"];
  if (
    key === "report_channel" ||
    key === "alias_of" ||
    key === "template" ||
    key === "tenant_id" ||
    key === "default_view_role"
  ) {
    return [{}, [null], true, 7];
  }
  if (key === "disabled" || key === "materialized") return [{}, [null], 7, "x", null];
  if (
    key === "page" ||
    key === "per_page" ||
    key === "total_pages" ||
    (key === "total_count" &&
      !(typeof parent === "object" && parent !== null && "effective_match_mode" in parent))
  ) {
    return [{}, [null], true, "x", [{}], null];
  }
  if (
    key === "truncated" &&
    !(typeof parent === "object" && parent !== null && "effective_match_mode" in parent)
  ) {
    return [{}, [null], 7, "x", [{}], null];
  }
  if (
    key === "priority" &&
    typeof parent === "object" &&
    parent !== null &&
    "is_default" in parent
  ) {
    return [{}, [null], true, "x", [{}], null];
  }
  if (key === "subzones" || key === "children" || key === "merged_from") {
    return [{}, true, 7, "x", null];
  }
  if (key === "exact_match" || key === "inherited_pair") {
    return [{}, [null], 7, "x", [{}], null];
  }
  if (key === "matched_on") return [{}, [null], true, 7, "x", null];
  if (
    key === "role" &&
    typeof parent === "object" &&
    parent !== null &&
    "zone_count" in parent &&
    "rrset_count" in parent &&
    !("slug" in parent)
  ) {
    return [{}, [], true, 7, null];
  }
  if (
    key === "private_status" &&
    typeof parent === "object" &&
    parent !== null &&
    !("ds_state" in parent)
  ) {
    return [{}, [null], true, 7, "x", null];
  }
  if (
    (key === "algorithm" || key === "key_bits") &&
    typeof parent === "object" &&
    parent !== null &&
    "dnskey" in parent &&
    !("ds_state" in parent)
  ) {
    return [{}, [null], true, "x", null];
  }
  if (key === "key_bits" && typeof value === "number") {
    return [{}, [null], true, "x", [{}]];
  }
  if (key === "accessible_group_count") return [{}, [null], true, "x", [{}], null];
  if (key === "generate_rule_count" || key === "generate_rules") {
    return [{}, [null], true, "x", [{}], null];
  }
  if (key === "generate_warnings") return [{}, true, 7, "x", null];
  if (
    key === "view" ||
    key === "comment" ||
    key === "linked_zone" ||
    key === "linked_view" ||
    key === "source_zone" ||
    key === "source_view" ||
    key === "warning" ||
    key === "rule_id" ||
    key === "matched_rule_id" ||
    key === "qname" ||
    key === "paired_preview"
  ) {
    return [{}, [null], true, 7];
  }
  if (
    key === "version" &&
    typeof parent === "object" &&
    parent !== null &&
    "inherited_pair" in parent
  ) {
    return [{}, [null], true, 7];
  }
  if (key === "type" && typeof parent === "object" && parent !== null && "nodata" in parent) {
    return [{}, [null], true, 7];
  }
  if (key === "start" || key === "stop" || key === "step") {
    return [{}, [null], true, "x", [{}], null];
  }
  if (
    key === "lhs" ||
    key === "rhs" ||
    key === "cidr" ||
    key === "template" ||
    key === "separator" ||
    key === "directive"
  ) {
    return [{}, [null], true, 7, null];
  }
  if (
    key === "tenants" ||
    key === "accessible_views" ||
    key === "views" ||
    key === "record_rules"
  ) {
    return [{}, true, 7, "x", ...(key === "views" || key === "record_rules" ? [] : [null])];
  }
  if (key === "views_mode") return [{}, [null], true, 7, null];
  if (key === "capabilities") {
    return typeof value === "object" && value !== null && !Array.isArray(value)
      ? [[null], true, 7, "x", [{}], null]
      : [{}, true, 7, "x"];
  }
  // F23 optional fields across Account, Zone, RRset, Tenant, Token, KeysSummary, ZoneCertificate, ManagedKey.
  const isObj = typeof parent === "object" && parent !== null;
  const inZoneCert = isObj && "cert_id" in parent && "dns01_enabled" in parent;
  const inZoneCertVer = isObj && "cert_id" in parent && "issued_at" in parent;
  const inZoneCertBundle = isObj && "cert_id" in parent && "cert_version" in parent;
  const inManagedKey = isObj && "key_id" in parent && "bindings" in parent;
  const inManagedKeyVer = isObj && "key_id" in parent && "private_missing" in parent;
  const inManagedKeyPriv = isObj && "key_id" in parent && "private_key_pem" in parent;
  const inManagedKeyCsr = isObj && "key_id" in parent && "csr_pem" in parent;
  const inAcmeAcct =
    isObj && "profile" in parent && "directory" in parent && "key_version" in parent;
  const inProfile = isObj && "directory" in parent && "challenge_type" in parent;
  const inAri = isObj && "start" in parent && "end" in parent;
  const inHashes =
    isObj &&
    ("bundle_sha256" in parent || "certificate_sha256" in parent || "fullchain_sha256" in parent);

  if (key === "policy" && isObj && ("username" in parent || "dnssec" in parent)) {
    return [[null], true, 7, "x", [{}], null];
  }
  if (key === "zone_certificates" || key === "managed_keys") {
    return [[null], true, 7, "x", [{}], null];
  }
  if (
    key === "manage_certificates" ||
    key === "download_certificates" ||
    key === "dns01_enabled" ||
    key === "download_zone_certificates" ||
    key === "auto_certificate" ||
    key === "key_is_global"
  ) {
    return [{}, [null], 7, "x", [{}], null];
  }
  if (key === "max_zone_certificates") {
    return [{}, [null], true, "x", [{}], null];
  }
  if (key === "certificate_status") {
    return [{}, [null], true, 7, "x", [{}]];
  }
  if (key === "extra_sans" || key === "certificate_extra_sans" || key === "certificates") {
    return [{}, true, 7, "x", null];
  }
  if (key === "certificate_key_id" || key === "certificate_profile") {
    return [{}, [null], true, 7, null];
  }
  if (inZoneCert) {
    if (key === "failure_count" || key === "key_version") {
      return [{}, [null], true, "x", [{}], null];
    }
    if (
      key === "record_name" ||
      key === "profile" ||
      key === "acme_profile" ||
      key === "key_id" ||
      key === "key_algorithm" ||
      key === "issuer" ||
      key === "serial" ||
      key === "etag" ||
      key === "last_error" ||
      key === "last_error_code" ||
      key === "version"
    ) {
      return [{}, [null], true, 7];
    }
    if (
      key === "not_before" ||
      key === "not_after" ||
      key === "last_attempt_at" ||
      key === "next_attempt_at" ||
      key === "created_at" ||
      key === "updated_at"
    ) {
      return [{}, [null], true, 7, "x", [{}]];
    }
    if (key === "hashes") return [[null], true, 7, "x", [{}]];
    if (key === "ari_window") return [{}, [null], true, 7, "x", [{}]];
  }
  if (inZoneCertVer) {
    if (
      key === "profile" ||
      key === "acme_profile" ||
      key === "revocation_reason" ||
      key === "private_key"
    ) {
      return [{}, [null], true, 7];
    }
    if (
      key === "not_before" ||
      key === "not_after" ||
      key === "issued_at" ||
      key === "replaced_at" ||
      key === "revoked_at"
    ) {
      return [{}, [null], true, 7, "x", [{}]];
    }
    if (key === "hashes") return [undefined, [null], true, 7, "x", [{}], null];
  }
  if (inZoneCertBundle) {
    if (key === "not_before" || key === "not_after") {
      return [{}, [null], true, 7, "x", [{}]];
    }
    if (key === "hashes") return [undefined, [null], true, 7, "x", [{}], null];
  }
  if (inHashes) {
    return [{}, [null], true, 7, null];
  }
  if (inAri) {
    if (key === "cert_id" || key === "explanation_url") return [{}, [null], true, 7, null];
    if (key === "fetched_at" || key === "retry_after" || key === "selected_at") {
      return [{}, [null], true, 7, "x", [{}]];
    }
  }
  if (inProfile) {
    if (
      key === "email" ||
      key === "acme_profile" ||
      key === "preferred_chain" ||
      key === "default_key_algorithm"
    ) {
      return [{}, [null], true, 7];
    }
    if (key === "account") return [{}, [null], true, 7, "x", [{}]];
  }
  if (inAcmeAcct) {
    if (key === "account_url" || key === "email" || key === "thumbprint") {
      return [{}, [null], true, 7];
    }
    if (key === "created_at" || key === "updated_at" || key === "key_rolled_at") {
      return [{}, [null], true, 7, "x", [{}]];
    }
  }
  if (inManagedKey) {
    if (
      key === "zone" ||
      key === "owner_record" ||
      key === "public_key_pem" ||
      key === "public_key_sha256" ||
      key === "last_rotation_reason"
    ) {
      return [{}, [null], true, 7];
    }
    if (key === "description" || key === "version") return [{}, [null], true, 7, null];
    if (key === "created_at" || key === "updated_at" || key === "last_rotated_at") {
      return [{}, [null], true, 7, "x", [{}]];
    }
  }
  if (inManagedKeyVer) {
    if (key === "rotation_reason") return [{}, [null], true, 7];
    if (
      key === "created_at" ||
      key === "activated_at" ||
      key === "replaced_at" ||
      key === "compromised_at"
    ) {
      return [{}, [null], true, 7, "x", [{}]];
    }
  }
  if (inManagedKeyPriv) {
    if (key === "zone" || key === "pqc_format") return [{}, [null], true, 7];
  }
  if (inManagedKeyCsr) {
    if (key === "zone") return [{}, [null], true, 7];
  }
  if (
    key === "role" &&
    typeof parent === "object" &&
    parent !== null &&
    ("allow_apex_ns" in parent || "networks" in parent)
  ) {
    return [{}, [], true, 7, null];
  }
  if (key === "auto_ptr") return [{}, [null], true, 7, "x"];
  if (key === "transfer") return [[null], true, 7, "x"];
  if (key === "primaries") return [{}, [null], true, 7, "x", [{}], null];
  if (full === "transfer.primaries.0.transport") return [{}, [null], true, 7, "x", null];
  if (value === null) return [undefined, {}, [null], true];
  if (typeof value === "string") {
    // A null may be right, as in a date that does not exist yet: the types say so.
    return [undefined, {}, [], true, 7, ...(instant.test(value) ? ["x", "2026-99-99"] : [])];
  }
  if (typeof value === "number") return always.filter((v) => typeof v !== "number" && v !== null);
  if (typeof value === "boolean") return always.filter((v) => typeof v !== "boolean");
  return always.filter((v) => v !== null);
}

describe("the answer of every operation", () => {
  beforeEach(async () => {
    await api.login("admin", simulatedPassword);
  });

  it("is checked", () => {
    expect(
      [...Object.keys(operations), ...Object.keys(silent), ...Object.keys(plainText)].sort(),
    ).toEqual(Object.keys(api).sort());
  });

  it.each(Object.keys(operations))("has a form that is not any other: %s", async (name) => {
    const run = await operations[name]?.();
    if (run === undefined) throw new Error("no operation");
    const right = await answerOf(run);
    expect(await codeOf(run, Response.json({ ...(right as object), unknown: 1 }))).toBeUndefined();
    const bodies = [null, {}, { items: null }, { items: [null] }, { items: {} }, [], "x", 7, true];
    for (const body of bodies) {
      expect(await codeOf(run, Response.json(body)), JSON.stringify(body)).toMatch(unread);
    }
    expect(await codeOf(run, new Response(null, { status: 204 }))).toMatch(unread);
    const found = places(right);
    expect(found.length).toBeGreaterThan(0);
    for (const place of found) {
      for (const other of wrongOnes(at(right, place), place, right)) {
        const where = `${place.join(".")}: ${JSON.stringify(other)}`;
        expect(await codeOf(run, Response.json(altered(right, place, other))), where).toMatch(
          unread,
        );
      }
    }
  });

  it.each(Object.keys(silent))("is nothing when there is nothing to say: %s", async (name) => {
    const run = await silent[name]?.();
    if (run === undefined) throw new Error("no operation");
    expect(await codeOf(run, new Response(null, { status: 204 }))).toBeUndefined();
    for (const body of [null, {}, { items: [] }]) {
      expect(await codeOf(run, Response.json(body))).toMatch(unread);
    }
  });

  it.each(Object.keys(plainText))("is plain text when expected: %s", async (name) => {
    const spec = plainText[name];
    if (spec === undefined) throw new Error("no operation");
    const run = await spec.prepare();
    expect(
      await codeOf(
        run,
        new Response(spec.sample, {
          headers: { "Content-Type": spec.media },
        }),
      ),
    ).toBeUndefined();
    expect(await codeOf(run, new Response(null, { status: 204 }))).toMatch(unread);
    expect(await codeOf(run, Response.json({ ok: true }))).toMatch(unread);
    expect(
      await codeOf(
        run,
        new Response("<html>login</html>", { headers: { "Content-Type": "text/html" } }),
      ),
    ).toMatch(unread);
  });

  it("has a role in a zone that can be given, which the one of an administrator is not", async () => {
    const run = await operations.setPermission?.();
    if (run === undefined) throw new Error("no operation");
    const right = await answerOf(run);
    for (const [role, code] of [
      ["viewer", undefined],
      ["editor", undefined],
      ["administrator", "foreign_answer"],
    ]) {
      expect(await codeOf(run, Response.json(altered(right, ["role"], role)))).toBe(code);
    }
  });

  // The pages have a text, or a drawing, for each of the words that they know.
  it.each([
    ["zones", ["items", 0, "role"]],
    ["zones", ["items", 0, "dnssec"]],
    ["status", ["state"]],
    ["status", ["warnings", 0, "code"]],
    ["servers", ["items", 0, "state"]],
    ["history", ["items", 0, "origin"]],
    ["history", ["items", 0, "changes", 0, "item"]],
    ["history", ["items", 0, "changes", 0, "action"]],
    ["queryLogEntries", ["items", 0, "transport"]],
    ["audit", ["items", 0, "origin"]],
    ["dnssec", ["state"]],
    ["dnssec", ["denial"]],
    ["dnssec", ["next_step"]],
    ["dnssec", ["allowed_actions", 0]],
    ["dnssec", ["keys", 0, "state"]],
    ["dnssec", ["ds", 0, "use"]],
    ["tokens", ["items", 0, "role"]],
    ["tsigKeys", ["items", 0, "algorithm"]],
    ["permissions", ["items", 0, "role"]],
  ])("has no word that the pages do not know: %s, %j", async (name, place) => {
    const run = await operations[name]?.();
    if (run === undefined) throw new Error("no operation");
    const right = await answerOf(run);
    expect(typeof at(right, place)).toBe("string");
    for (const word of ["another", "constructor", ""]) {
      expect(await codeOf(run, Response.json(altered(right, place, word)))).toMatch(unread);
    }
  });
});

describe("an instant", () => {
  const take = (until: string) => {
    vi.spyOn(transportModule, "transport").mockResolvedValue(
      Response.json({ enabled: true, until, version: "v1" }),
    );
    return api.serverSwitch("debug", signal).then(
      () => true,
      () => false,
    );
  };

  it.each(instants)("is of RFC 3339, with its time zone: %s", async (text) => {
    expect(await take(text)).toBe(true);
    expect(() => new Date(text).toISOString()).not.toThrow();
  });

  it.each(notInstants)("is nothing else, whatever the browser says: %j", async (text) => {
    expect(await take(text)).toBe(false);
  });
});

it("goes to the same address for a name with half of a pair, which no address can have", async () => {
  const spy = vi
    .spyOn(transportModule, "transport")
    .mockResolvedValue(new Response(null, { status: 204 }));
  await api.zone(untrusted("a\ud800/b"), signal).catch(() => undefined);
  expect(spy.mock.calls[0]?.[0]).toBe("/api/v1/zones/a%EF%BF%BD%2Fb");
});

it("accepts non-ASCII UTF-8 in ImportZoneWarning.type as free text", async () => {
  await api.login("admin", simulatedPassword);
  vi.spyOn(transportModule, "transport").mockResolvedValue(
    Response.json({
      format: "bind",
      imported: 0,
      skipped: 1,
      dry_run: true,
      warnings: [
        { line: 2, name: "bad.example.net", type: "TIPO-Ç\u200b", message: "Unknown type." },
      ],
    }),
  );
  const res = await api.importZone(
    zone,
    { format: "bind", content: "bad 300 IN TIPO-Ç x\n" },
    true,
  );
  expect(res.warnings).toHaveLength(1);
  expect(res.warnings[0]?.type).toBe("TIPO-Ç\u200b");
});

it("validates F21 $GENERATE response shapes", () => {
  const sampleRule = {
    id: "550e8400-e29b-41d4-a716-446655440000",
    zone: "0.2.192.in-addr.arpa",
    view: null,
    priority: 0,
    disabled: false,
    comment: "Pool",
    mode: "range",
    start: 1,
    stop: 254,
    step: 1,
    lhs: "$",
    ttl: 3600,
    type: "PTR",
    rhs: "host-$.clients.example.com.",
    directive: "$GENERATE 1-254 $ 3600 IN PTR host-$.clients.example.com.",
    linked_pair: true,
    linked_zone: "clients.example.com",
    linked_view: null,
    suppress_paired_override: true,
    override_mode: "rrtype",
    expand_in_xfr: false,
    inherited_pair: false,
    source_zone: null,
    source_view: null,
    status: "active",
    warning: null,
    range_count: 254,
    range_exact: true,
    version: "019c0ef1d000000000a1b2c3d4e5f607",
  };
  expect(isGenerateRule(sampleRule)).toBe(true);
  expect(isGenerateRule({ ...sampleRule, mode: "invalid" })).toBe(false);
  expect(isGenerateRuleList({ items: [sampleRule], warnings: [] })).toBe(true);
  expect(
    isGenerateRuleCreateResult({
      dry_run: true,
      rule: sampleRule,
      samples: [
        {
          position: "first",
          name: "1.0.2.192.in-addr.arpa.",
          type: "PTR",
          ttl: 3600,
          records: ["host-1.clients.example.com."],
        },
      ],
      paired_samples: [],
      warnings: [],
    }),
  ).toBe(true);
  expect(
    isGeneratePreviewResult({
      qname: "42.0.2.192.in-addr.arpa",
      type: "PTR",
      source: "generate",
      nodata: false,
      rrsets: [
        {
          name: "42.0.2.192.in-addr.arpa.",
          type: "PTR",
          ttl: 3600,
          records: ["host-42.clients.example.com."],
        },
      ],
      matched_rule_id: sampleRule.id,
      inherited_pair: false,
      override_active: false,
      paired_override_suppressed: false,
      paired_preview: null,
    }),
  ).toBe(true);
});

it("validates F22 navigation, compact zone, tree, and search response shapes", () => {
  expect(
    isZonesCompact({
      items: [
        {
          name: "example.com",
          kind: "primary",
          role: "editor",
          rrset_count: 10,
          inactive_rrset_count: 0,
          dnssec: "active",
          disabled: false,
          generate_rule_count: 1,
          record_groups: ["std-site-01"],
          tenant_id: null,
          default_view_role: "editor",
          accessible_views: ["internal"],
          version: "019c0ef1d000000000a1b2c3d4e5f607",
          updated_at: "2026-01-31T12:00:00Z",
        },
      ],
      next_cursor: null,
      total_count: 1,
      page: 1,
      per_page: 100,
      total_pages: 1,
      truncated: false,
    }),
  ).toBe(true);
  expect(
    isDomainTree({
      tlds: [
        {
          tld: "com",
          zone_count: 1,
          zones: [
            {
              name: "example.com",
              kind: "primary",
              role: "viewer",
              dnssec: "unsigned",
              disabled: false,
              rrset_count: 4,
              generate_rule_count: 0,
              record_groups: [],
              default_view_role: "viewer",
              accessible_views: [],
              tenant_id: null,
              subzones: [],
            },
          ],
        },
      ],
      record_groups: [
        {
          name: "std-site-01",
          description: "Standard",
          disabled: false,
          rrset_count: 2,
          zone_count: 1,
          role: "viewer",
          tenant_id: null,
        },
      ],
      total_zones: 1,
      total_groups: 1,
    }),
  ).toBe(true);
  expect(
    isZoneTree({
      zone: "example.com",
      kind: "primary",
      role: "viewer",
      dnssec: "unsigned",
      disabled: false,
      default_view_role: "viewer",
      views: [
        {
          name: "@default",
          is_default: true,
          role: "viewer",
          rrset_count: 4,
          generate_rule_count: 0,
          record_groups: [],
        },
      ],
      linked_groups: [],
      generate_rule_count: 0,
      branch: {
        view: null,
        prefix: "",
        disabled: false,
        total_children: 1,
        next_cursor: null,
        children: [
          {
            label: "www",
            relative_name: "www",
            fqdn: "www.example.com",
            has_children: false,
            child_count: 0,
            rrset_count: 1,
            own_rrset_count: 1,
            group_rrset_count: 0,
            records: [
              {
                type: "A",
                ttl: 300,
                record_count: 1,
                preview: ["192.0.2.1"],
                active: true,
                disabled: false,
                origin: "direct",
                source_group: null,
                overridden: false,
              },
            ],
            next_cursor: null,
          },
        ],
        records: [],
        generate_rule_count: 0,
        linked_groups: [],
      },
    }),
  ).toBe(true);
  expect(
    isGroupTree({
      group: {
        name: "std-site-01",
        description: "Standard",
        disabled: false,
        allow_apex_ns: false,
        rrset_count: 1,
        inactive_rrset_count: 0,
        zone_count: 1,
        created_at: "2026-01-31T12:00:00Z",
        updated_at: "2026-01-31T12:00:00Z",
        content_version: "019c0ef1d000000000a1b2c3d4e5f607",
        version: "019c0ef1d000000000a1b2c3d4e5f607",
        tenant_id: null,
        role: "viewer",
      },
      records: [
        {
          name: "www",
          type: "A",
          ttl: 300,
          records: ["192.0.2.10"],
          merge: false,
          disabled: false,
          active: true,
        },
      ],
      total_records: 1,
      next_cursor: null,
      linked_zones: [{ zone: "example.com", view: null, position: 0 }],
    }),
  ).toBe(true);
  expect(
    isSearchRecordsPage({
      items: [
        {
          kind: "zone_record",
          fqdn: "www.example.com",
          name: "www",
          type: "A",
          ttl: 300,
          records: ["192.0.2.1"],
          zone: "example.com",
          view: null,
          origin: "direct",
          source_group: null,
          overridden: false,
          generate_rule_id: null,
          active: true,
          disabled: false,
          exact_match: true,
          matched_on: "name",
        },
      ],
      total_count: 1,
      page: 1,
      per_page: 50,
      total_pages: 1,
      next_cursor: null,
      truncated: false,
      effective_match_mode: "auto",
    }),
  ).toBe(true);
});
