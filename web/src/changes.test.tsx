import { act, screen, waitFor, within } from "@testing-library/react";
import type { UserEvent } from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { api } from "./api/client";
import * as transportModule from "./api/transport";
import { scenario } from "./mock/scenario";
import { simulatedPassword } from "./mock/state";
import { paste, renderAs } from "./test/render";

/*
 * Every change that the pages can ask for, when nobody says what became of it. The page must not
 * say what it does not know, nor lose what was typed, and another attempt must not do it twice.
 */

type Scope = Pick<typeof screen, "findByRole" | "getByLabelText" | "findByLabelText">;

interface Change {
  /** The function of the API that it is about. */
  operation: keyof typeof api;
  path: string;
  /** Fills what there is to fill, and returns where the button is. */
  open?: (user: UserEvent) => Promise<Scope>;
  button: string | RegExp;
  /** What was typed, by the name of its field. */
  typed?: Record<string, string>;
  /** What the page says when it works. */
  works: string | RegExp;
  /** What it says of another attempt, when the first one was made and its answer was lost. */
  again?: string | RegExp;
}

const press = async (user: UserEvent, name: string | RegExp, scope: Scope = screen) => {
  await user.click(await scope.findByRole("button", { name }));
};
const inDialog = async () => within(await screen.findByRole("dialog"));
const fill = async (user: UserEvent, scope: Scope, texts: Record<string, string>) => {
  for (const [label, text] of Object.entries(texts)) {
    const field = await scope.findByLabelText(label);
    await user.clear(field);
    await paste(user, field, text);
  }
};

const earlier = "An earlier attempt may have been done";
const authority = { "Name servers": "ns1.example.net", Contact: "hostmaster@example.net" };

/** A page with fields. */
const page = (typed: Record<string, string>) => ({
  typed,
  open: async (user: UserEvent) => {
    await fill(user, screen, typed);
    return screen;
  },
});
/** A dialog, with fields or only a question. */
const dialog = (opener: string | RegExp, typed: Record<string, string> = {}) => ({
  typed,
  open: async (user: UserEvent) => {
    await press(user, opener);
    const scope = await inDialog();
    await fill(user, scope, typed);
    return scope;
  },
});

const changes: Record<string, Change> = {
  "a zone": {
    operation: "createZones",
    path: "/zones/new",
    ...page({ "Zone name": "new.example", ...authority }),
    button: "Create zone",
    works: /^Zone new\.example created/,
    again: "The zone new.example already exists.",
  },
  "a reverse zone": {
    operation: "createZones",
    path: "/zones/new-reverse",
    ...page({ "Block of addresses": "198.51.100.0/24", ...authority }),
    button: "Create zone",
    works: "Reverse zone created.",
    again: "The reverse zone was already there.",
  },
  "the deletion of a zone": {
    operation: "deleteZone",
    path: "/zones/example.org/settings",
    ...dialog("Delete zone…", { "Type example.org to confirm": "example.org" }),
    button: "Delete zone",
    works: /^Zone example\.org deleted/,
  },
  "records, from the bar": {
    operation: "saveBatch",
    path: "/zones/example.net?name=www",
    open: async (user) => {
      await press(user, "Delete www AAAA");
      return screen;
    },
    // In the bar, and then in the review, which opens by itself.
    button: /^Save (changes|1 change)$/,
    works: "1 change saved.",
    again: "The change was already saved.",
  },
  "a restoration": {
    operation: "restore",
    path: "/zones/example.net/history",
    open: async (user) => {
      const [show] = await screen.findAllByRole("button", { name: /^Show \d+ change/ });
      await user.click(show as Element);
      await press(user, /^Restore the previous value of www A/);
      return inDialog();
    },
    button: "Restore 1 set",
    works: "Restored as a new change.",
  },
  "a step of DNSSEC": {
    operation: "dnssecAction",
    path: "/zones/example.org/dnssec",
    ...dialog("Confirm the DS"),
    button: "The DS is published",
    works: "DS confirmed.",
  },
  "the query log of a zone": {
    operation: "setZoneQueryLog",
    path: "/zones/example.net/settings",
    button: "Turn query logging on",
    works: "Query logging is on.",
  },
  "the ECS setting of a zone": {
    operation: "setZoneEcs",
    path: "/zones/example.net/settings",
    button: "Turn ECS on",
    works: "EDNS Client Subnet is on for this zone.",
  },
  "the protocol options of a zone": {
    operation: "setZoneOptions",
    path: "/zones/example.net/settings",
    button: "Save protocol options",
    works: "DNS protocol options saved.",
  },
  "a clone of a zone": {
    operation: "cloneZone",
    path: "/zones/example.org/settings",
    ...page({ "Clone to new zone name": "cloned-change.example" }),
    button: "Clone zone",
    works: /^Zone cloned to cloned-change\.example/,
    again: "The zone cloned-change.example already exists.",
  },
  "a TSIG key": {
    operation: "createTsigKey",
    path: "/zones/example.net/tsig-keys",
    ...dialog("New key", { Name: "web2", "At or below the name": "web2.example.net" }),
    button: "Create key",
    works: "Copy the secret now",
  },
  "the deletion of a TSIG key": {
    operation: "deleteTsigKey",
    path: "/zones/example.net/tsig-keys",
    ...dialog("Delete certbot-web1"),
    button: "Delete key",
    works: /^Key certbot-web1 deleted/,
  },
  "the scope of a TSIG key": {
    operation: "updateTsigKey",
    path: "/zones/example.net/tsig-keys",
    open: async (user) => {
      await press(user, "Edit scope of certbot-web1");
      const scope = await inDialog();
      await user.click(scope.getByLabelText("Only ACME challenges"));
      return scope;
    },
    button: "Save scope",
    works: /^Scope of certbot-web1 updated/,
  },
  "the rotation of a TSIG key": {
    operation: "rotateTsigKey",
    path: "/zones/example.net/tsig-keys",
    ...dialog("Rotate certbot-web1"),
    button: "Rotate secret",
    works: "Copy the secret now",
  },
  "importing a DNSSEC key": {
    operation: "importDnssecKey",
    path: "/zones/shop.example.com/dnssec",
    ...dialog("Import key", {
      "Private key (PEM or BIND v1.3)":
        "Private-key-format: v1.3\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
    }),
    button: "Import key",
    works: /^DNSSEC key imported/,
  },
  "a view": {
    operation: "createView",
    path: "/zones/example.net/views",
    ...dialog("New view", {
      Name: "eu",
      Priority: "25",
      "Networks (CIDR)": "198.51.100.0/24",
      "Countries (ISO alpha-2)": "DE",
    }),
    button: "Create view",
    works: /^View eu created/,
  },
  "a view change": {
    operation: "updateView",
    path: "/zones/example.net/views",
    ...dialog("Edit view internal", {
      Priority: "15",
      "Networks (CIDR)": "192.0.2.0/24",
    }),
    button: "Save view",
    works: /^View internal saved/,
  },
  "the deletion of a view": {
    operation: "deleteView",
    path: "/zones/example.net/views",
    ...dialog("Delete view internal"),
    button: "Delete view",
    works: /^View internal deleted/,
  },
  "a $GENERATE rule": {
    operation: "createGenerateRule",
    path: "/zones/example.net/generate",
    ...dialog("New rule", {
      Start: "1",
      Stop: "10",
      "Owner template (LHS)": "dyn-$",
      "RDATA template (RHS)": "192.0.2.$",
    }),
    button: "Create rule",
    works: /^\$GENERATE rule created/,
    again: "The rule was already created.",
  },
  "a $GENERATE rule change": {
    operation: "updateGenerateRule",
    path: "/zones/example.net/generate",
    ...dialog("Edit generate rule gen-fwd-1", {
      Priority: "25",
    }),
    button: "Save rule",
    works: "$GENERATE rule saved.",
  },
  "the deletion of a $GENERATE rule": {
    operation: "deleteGenerateRule",
    path: "/zones/example.net/generate",
    ...dialog("Delete generate rule gen-fwd-1"),
    button: "Delete rule",
    works: "$GENERATE rule deleted.",
  },
  "a token": {
    operation: "createToken",
    path: "/account",
    ...dialog("New token", { Name: "lego", "Zone names": "example.net" }),
    button: "Create token",
    works: "Copy the token now",
  },
  "the end of a token": {
    operation: "deleteToken",
    path: "/account",
    ...dialog("Revoke old"),
    button: "Revoke token",
    works: /^Token old revoked/,
  },
  "an account": {
    operation: "createUser",
    path: "/users",
    ...dialog("New account", { "User name": "grace", "Temporary password": "a temporary phrase" }),
    button: "Create account",
    works: /^Account grace created/,
  },
  "the details of an account": {
    operation: "updateUser",
    path: "/users/viewer",
    ...page({ Email: "mine@example.net" }),
    button: "Save",
    works: /^Account viewer saved/,
    again: "Account viewer already has these values.",
  },
  "the end of the access of an account": {
    operation: "updateUser",
    path: "/users/viewer",
    button: "Deactivate",
    works: /can no longer sign in/,
  },
  "a temporary password": {
    operation: "updateUser",
    path: "/users/viewer",
    ...dialog("Reset password…", { "Temporary password": "a temporary phrase" }),
    button: "Reset password",
    works: /^Password of viewer reset/,
  },
  "the deletion of an account": {
    operation: "deleteUser",
    path: "/users/viewer",
    ...dialog("Delete account…", { "Type viewer to confirm": "viewer" }),
    button: "Delete account",
    works: /^Account viewer deleted/,
  },
  "the access to a zone": {
    operation: "setPermission",
    path: "/users/viewer",
    ...page({ "Give access to the zone": "shop.example.com" }),
    button: "Give access",
    works: /is now viewer in/,
  },
  "another role in a zone": {
    operation: "setPermission",
    path: "/users/editor",
    button: "Make viewer in example.net",
    works: /is now viewer in/,
  },
  "the end of the access to a zone": {
    operation: "deletePermission",
    path: "/users/editor",
    button: "Remove access to example.net",
    works: /no longer reaches/,
  },
  "the access to a record group": {
    operation: "setGroupPermission",
    path: "/users/viewer",
    ...page({ "Record group": "mail-common" }),
    button: "Give group access",
    works: /is now viewer in record group/,
  },
  "the end of the access to a record group": {
    operation: "deleteGroupPermission",
    path: "/users/editor",
    button: "Remove access to record group std-site-01",
    works: /no longer reaches record group/,
  },
  "a tenant": {
    operation: "createTenant",
    path: "/tenants",
    ...dialog("New tenant", { Slug: "gamma", Name: "Gamma Labs" }),
    button: "Create tenant",
    works: /^Tenant gamma created/,
    again: /already exists/,
  },
  "tenant settings": {
    operation: "updateTenant",
    path: "/tenants/acme",
    ...page({ Description: "Updated tenant description" }),
    button: "Save tenant settings",
    works: /^Tenant acme saved/,
    again: "Tenant acme already has these values.",
  },
  "the deletion of a tenant": {
    operation: "deleteTenant",
    path: "/tenants/beta",
    ...dialog("Delete tenant…", { "Type the tenant slug to confirm": "beta" }),
    button: "Delete tenant",
    works: /^Tenant beta deleted/,
  },
  "a tenant member": {
    operation: "setTenantMember",
    path: "/tenants/acme",
    ...page({ "Add existing account": "viewer" }),
    button: "Add tenant member",
    works: /is now tenant_viewer in tenant/,
  },
  "removing a tenant member": {
    operation: "deleteTenantMember",
    path: "/tenants/acme",
    button: "Remove acme-viewer from acme",
    works: /removed from tenant/,
  },
  "the end of a server": {
    operation: "retireServer",
    path: "/servers",
    ...dialog("Retire ns4-old", { "Type ns4-old to confirm": "ns4-old" }),
    button: "Retire server",
    works: /is no longer part of the group/,
  },
  "the query log of a server": {
    operation: "setServerSwitch",
    path: "/logs",
    button: "Turn query logging on",
    works: "Turned query logging on.",
  },
  "the debug mode": {
    operation: "setServerSwitch",
    path: "/logs",
    button: "Turn debug mode on",
    works: "Turned debug mode on.",
  },
  "a record group": {
    operation: "createRecordGroup",
    path: "/record-groups",
    ...dialog("New record group", { Name: "web-shared", Description: "Shared web records" }),
    button: "Create record group",
    works: /^Record group web-shared created/,
    again: "A record group with this name already exists.",
  },
  "record group settings": {
    operation: "updateRecordGroup",
    path: "/record-groups/std-site-01/settings",
    ...page({ Description: "Updated profile description" }),
    button: "Save settings",
    works: "Record group settings saved.",
  },
  "the deletion of a record group": {
    operation: "deleteRecordGroup",
    path: "/record-groups/mail-common/settings",
    ...dialog("Delete record group…", { "Type mail-common to confirm": "mail-common" }),
    button: "Delete record group",
    works: /^Record group mail-common deleted/,
  },
  "group records, from the bar": {
    operation: "applyGroupBatch",
    path: "/record-groups/std-site-01",
    open: async (user) => {
      await press(user, "Delete www A");
      return screen;
    },
    button: /^Save (changes|1 change)$/,
    works: "1 change saved.",
    again: "The change was already saved.",
  },
  "attaching a record group": {
    operation: "attachRecordGroup",
    path: "/record-groups/mail-common/zones",
    open: async (user) => {
      await press(user, "Attach to zones");
      const scope = await inDialog();
      await user.click(await scope.findByLabelText("example.net"));
      return scope;
    },
    button: "Attach to zone",
    works: "Attached record group to 1 target.",
    again: /already attached/,
  },
  "a group restoration": {
    operation: "restoreGroup",
    path: "/record-groups/std-site-01/history",
    open: async (user) => {
      const [show] = await screen.findAllByRole("button", { name: /^Show \d+ change/ });
      await user.click(show as Element);
      await press(user, /^Restore the previous value of www A/);
      return inDialog();
    },
    button: "Restore 1 set",
    works: "Restored as a new change.",
  },
  "a password": {
    operation: "changePassword",
    path: "/password",
    ...page({
      "Current password": simulatedPassword,
      "New password": "a long phrase of mine",
      "Repeat the new password": "a long phrase of mine",
    }),
    button: "Change password",
    works: /^Password changed/,
    again: "The current password is wrong.",
  },
};

/** What changes nothing of the zones or of the accounts. */
const others = [
  ...[
    "login",
    "logout",
    "me",
    "status",
    "zones",
    "listZones",
    "listZonesCompact",
    "zonesLogging",
    "zone",
    "rrsets",
    "listRRsets",
    "getRRset",
    "getDomainTree",
    "getZoneTree",
    "getGroupTree",
    "searchRecords",
  ],
  ...["putRRset", "history", "listRecordGroups", "getRecordGroup", "listGroupRRsets"],
  ...[
    "putGroupRRset",
    "deleteGroupRRset",
    "listGroupZones",
    "detachRecordGroup",
    "listGroupHistory",
  ],
  ...[
    "listViews",
    "getView",
    "listGenerateRules",
    "previewGenerateRule",
    "transferStatus",
    "catalogMembers",
    "importZone",
    "exportZone",
  ],
  ...["setZoneTransfer", "resyncZone", "notifyZone", "addCatalogMember", "deleteCatalogMember"],
  ...["planBatch", "planRestore", "dnssec", "tsigKeys", "tokens", "users", "user", "permissions"],
  ...[
    "getPermission",
    "listGroupPermissions",
    "getGroupPermission",
    "listTenants",
    "getTenant",
    "listTenantMembers",
    "getTenantMember",
  ],
  ...["servers", "queryLogEntries", "exportQueries", "audit", "accessLog", "serverSwitch"],
  ...[
    "reauthenticate",
    "keysSummary",
    "allDnssecKeys",
    "allTsigKeys",
    "exportDnssecKey",
    "exportTsigKey",
    "tlsStatus",
    "installTlsCertificate",
    "generateTlsCsr",
    "cancelTlsCsr",
    "exportTlsKey",
    "renewAcmeCertificate",
    "rollAcmeAccountKey",
    "systemKeysStatus",
    "generateSystemSecret",
    "rotateMasterKey",
  ],
  ...[
    "zoneCertificate",
    "listZoneCertificates",
    "getZoneCertificate",
    "createRecordCertificate",
    "configureZoneCertificate",
    "renewZoneCertificate",
    "revokeZoneCertificate",
    "uploadZoneCertificate",
    "deleteZoneCertificate",
    "zoneCertificateBundle",
    "zoneCertificateFile",
    "zoneCertificateHistory",
    "zoneCertificateVersion",
    "allZoneCertificates",
    "zoneCertProfiles",
    "rollZoneAcmeAccountKey",
    "listZoneManagedKeys",
    "allManagedKeys",
    "createManagedKey",
    "getManagedKey",
    "updateManagedKey",
    "deleteManagedKey",
    "rotateManagedKey",
    "listManagedKeyVersions",
    "getManagedKeyPrivate",
    "exportManagedKey",
    "generateManagedKeyCsr",
  ],
];

const { signal } = new AbortController();

async function start({ path, open }: Change) {
  await api.login("admin", simulatedPassword);
  await api.createToken({
    name: "old",
    role: "viewer",
    zones: null,
    acme_only: false,
    acme_name: null,
    expires_at: null,
  });
  const { user } = await renderAs("admin", path);
  return { user, scope: open ? await open(user) : screen };
}

/** The button, where it is now: the review of the records opens after the first attempt. */
async function pressIn(user: UserEvent, scope: Scope, { button, operation }: Change) {
  const at =
    (operation === "saveBatch" || operation === "applyGroupBatch") && screen.queryByRole("dialog")
      ? await inDialog()
      : scope;
  await press(user, button, at);
}

/** How many changes the server made, by its own records. */
async function made(): Promise<string[]> {
  const audit = await api.audit("", null, signal);
  const history = await api.history("example.net", "", null, signal);
  // What changes a zone, and not its records, is in both.
  const batches = history.items.filter(({ changes }) => changes.some((c) => c.item === "rrset"));
  return [...audit.items, ...batches].map(({ id }) => id);
}

it("are all here", () => {
  const tried = Object.values(changes).map(({ operation }) => operation as string);
  expect([...new Set([...tried, ...others])].sort()).toEqual(Object.keys(api).sort());
});

describe.each(Object.entries(changes))("%s", (_, change) => {
  const failures: [string, () => Response][] = [
    [
      "The server did not answer.",
      () => {
        throw new TypeError("Failed to fetch");
      },
    ],
    ...[502, 504, 500, 503, 200].map((status): [string, () => Response] => [
      `HTTP status ${String(status)}`,
      () => new Response("<html></html>", { status }),
    ]),
  ];

  it("may have been made when there is no answer of the API, and nothing typed is lost", async () => {
    const { user, scope } = await start(change);
    const { transport } = transportModule;
    let fail: (() => Response) | undefined;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      const dry = new URL(path, "http://test.invalid").searchParams.get("dry_run") === "true";
      return fail === undefined || init.method === "GET" || dry ? transport(path, init) : fail();
    });
    for (const [text, failure] of failures) {
      fail = failure;
      await pressIn(user, scope, change);
      const message = await screen.findByText(
        (content) => content.includes(text) && content.includes("may have been done, or not"),
      );
      const title = message.closest(".notice")?.querySelector(".notice-title")?.textContent;
      expect(title).toMatch(/^(It may have been done|The changes may have been saved)$/);
      expect(document.body.textContent).not.toMatch(
        /Could not|Nothing was|was (not|refused)|accepted the change|already exists/,
      );
      for (const [label, value] of Object.entries(change.typed ?? {})) {
        expect(scope.getByLabelText<HTMLInputElement>(label).value).toBe(value);
      }
    }
    // The page is not a dead end: the same button does it as soon as the server answers.
    fail = undefined;
    await pressIn(user, scope, change);
    expect(await screen.findByText((_text, element) => says(element, change.works))).toBeDefined();
    expect(screen.queryByText(earlier)).toBeNull();
  });

  it("is not made twice when it was made and its answer was lost", async () => {
    const { user, scope } = await start(change);
    const before = await made();
    scenario.set({ loseNext: true });
    await pressIn(user, scope, change);
    await screen.findByText(/^The server did not answer\. What you asked may have been done/);
    expect(scenario.get().loseNext).toBe(false);
    const once = await made();
    expect(once.length).toBe(before.length + 1);
    await pressIn(user, scope, change);
    await screen.findByText(change.again ?? earlier);
    await waitFor(async () => {
      expect((await made()).length).toBe(once.length);
    });
  });
});

it("drops an in-flight DNSSEC reading when a DNSSEC action has no answer", async () => {
  const { user } = await renderAs("admin", "/zones/example.org/dnssec");
  await screen.findByText("Signed, waiting for the DS at the registrar");

  // Trigger a normal failure and close the dialog so ConfirmDialog starts a background reload.
  await press(user, "Confirm the DS");
  let scope = await inDialog();
  scenario.set({ responses: "failing" });
  await press(user, "The DS is published", scope);
  await screen.findByText("Could not change DNSSEC");
  scenario.set({ responses: "normal" });

  const { transport } = transportModule;
  const staleResponse = await transport("/api/v1/zones/example.org/dnssec", { method: "GET" });
  const staleBody = (await staleResponse.json()) as Record<string, unknown>;

  let reloadSignal: AbortSignal | undefined;
  let resolveReload: ((response: Response) => void) | undefined;
  vi.spyOn(transportModule, "transport").mockImplementation((path, init) => {
    if (path === "/api/v1/zones/example.org/dnssec" && (init.method ?? "GET") === "GET") {
      reloadSignal = init.signal ?? undefined;
      return new Promise<Response>((resolve) => {
        resolveReload = resolve;
      });
    }
    if (path === "/api/v1/zones/example.org/dnssec/confirm-ds") {
      return Promise.reject(new TypeError("Failed to fetch"));
    }
    return transport(path, init);
  });

  await press(user, "Cancel", scope);
  await waitFor(() => {
    expect(reloadSignal).toBeDefined();
  });
  expect(reloadSignal?.aborted).toBe(false);

  // While that GET /dnssec is still in flight, submit an action whose answer is lost.
  await press(user, "Confirm the DS");
  scope = await inDialog();
  await press(user, "The DS is published", scope);
  await screen.findByText("It may have been done");

  expect(reloadSignal?.aborted).toBe(true);
  await act(async () => {
    resolveReload?.(
      Response.json({
        ...staleBody,
        warnings: [
          {
            index: null,
            field: null,
            name: null,
            type: null,
            detail: "Stale reading from before the change.",
          },
        ],
      }),
    );
    await Promise.resolve();
  });
  expect(screen.queryByText("Stale reading from before the change.")).toBeNull();
});

/** A text that may have the name of something in an element of its own. */
function says(element: Element | null, text: string | RegExp): boolean {
  if (element === null) return false;
  const matches = (node: Element) => {
    const content = node.textContent.trim();
    return typeof text === "string" ? content === text : text.test(content);
  };
  return matches(element) && ![...element.children].some(matches);
}
