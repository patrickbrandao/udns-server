import { screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import * as transportModule from "../api/transport";
import { effectiveViewRole } from "../layout/access";
import { simulatedPassword } from "../mock/state";
import { seriousViolations } from "../test/axe";
import { paste, renderAs } from "../test/render";

const button = (name: string | RegExp) => screen.findByRole("button", { name });
const inDialog = async (name?: string) =>
  within(await screen.findByRole("dialog", name === undefined ? {} : { name }));

describe("F19 multi-tenancy, granular permissions, and view isolation", () => {
  it("configures granular zone/view/capability/record-rule matrix, group permissions, and tenants in UserPage", async () => {
    const { user, container } = await renderAs("admin", "/users/editor");
    await screen.findByRole("heading", { level: 1, name: "Account editor" });

    // All three F19 sections are present.
    expect(
      await screen.findByRole("heading", { level: 2, name: "Zone & view permissions" }),
    ).toBeDefined();
    expect(
      await screen.findByRole("heading", { level: 2, name: "Record group permissions" }),
    ).toBeDefined();
    expect(await screen.findByRole("heading", { level: 2, name: "Tenants" })).toBeDefined();

    // Expand example.net in the zone & view matrix.
    await user.click(await button("Configure example.net"));
    const panel = await screen.findByRole("region", { name: "Configure example.net" });

    // Switch to Specific views, set @default to viewer, internal to editor, add custom view "partner",
    // enable manage_views capability, and add a record rule.
    await user.click(within(panel).getByLabelText("Specific views"));
    await waitFor(() => {
      expect(within(panel).getByLabelText("Role for view internal")).toBeDefined();
    });
    await user.selectOptions(within(panel).getByLabelText("Default view role"), "viewer");
    await user.selectOptions(within(panel).getByLabelText("Role for view internal"), "editor");
    await paste(user, within(panel).getByLabelText("Add named view"), "partner");
    await user.click(within(panel).getByRole("button", { name: "Add view" }));
    await user.selectOptions(within(panel).getByLabelText("Role for view partner"), "viewer");

    await user.click(within(panel).getByLabelText("Manage views"));
    await user.click(within(panel).getByRole("button", { name: "Add rule" }));
    await paste(user, within(panel).getByLabelText("Pattern 1"), "*.app.example.net");
    await user.clear(within(panel).getByLabelText("Record types 1"));
    await paste(user, within(panel).getByLabelText("Record types 1"), "A, AAAA, TXT");

    await user.click(within(panel).getByRole("button", { name: "Save permissions" }));
    expect(
      await screen.findByText(/Granular permissions for editor in example\.net saved\./),
    ).toBeDefined();

    // Verify persisted via API.
    const saved = await api.getPermission("editor", "example.net", new AbortController().signal);
    expect(saved.views_mode).toBe("explicit");
    expect(saved.capabilities?.manage_views).toBe(true);
    expect(saved.record_rules).toEqual([
      { pattern: "*.app.example.net", types: ["A", "AAAA", "TXT"] },
    ]);

    // Update record group permission role & add tenant membership.
    await user.selectOptions(
      await screen.findByLabelText("Role in record group std-site-01"),
      "editor",
    );
    expect(
      await screen.findByText(/editor is now editor in record group std-site-01\./),
    ).toBeDefined();

    await user.selectOptions(await screen.findByLabelText("Add to tenant"), "acme");
    await user.selectOptions(await screen.findByLabelText("Tenant role"), "tenant_editor");
    await user.click(await button("Add to tenant"));
    expect(await screen.findByText(/editor added to tenant/)).toBeDefined();

    expect(await seriousViolations(container)).toEqual([]);
  });

  it("manages tenants as Global Admin including quotas, allowed suffixes, members, and 409 tenant_in_use force delete", async () => {
    const { user, container } = await renderAs("admin", "/tenants");
    await screen.findByRole("heading", { level: 1, name: "Tenants" });
    expect(await screen.findByRole("link", { name: "acme" })).toBeDefined();
    expect(await seriousViolations(container)).toEqual([]);

    // Create a new tenant with quotas and allowed suffixes.
    await user.click(await button("New tenant"));
    const dialog = await inDialog("New tenant");
    await paste(user, dialog.getByLabelText("Slug"), "delta");
    await paste(user, dialog.getByLabelText("Name"), "Delta Hosting");
    await paste(user, dialog.getByLabelText("Description"), "Managed DNS customer");
    await user.clear(dialog.getByLabelText("Max zones"));
    await paste(user, dialog.getByLabelText("Max zones"), "3");
    await paste(user, dialog.getByLabelText("Allowed zone suffixes"), "delta.example");
    await user.click(dialog.getByRole("button", { name: "Create tenant" }));

    await screen.findByRole("heading", { level: 1, name: "Tenant delta" });
    expect(await screen.findByText("Delta Hosting")).toBeDefined();
    expect((await screen.findAllByText("delta.example")).length).toBeGreaterThan(0);

    // Add an existing account as a member.
    await paste(user, await screen.findByLabelText("Add existing account"), "viewer");
    await user.selectOptions(await screen.findByLabelText("Tenant role"), "tenant_admin");
    await user.click(await button("Add tenant member"));
    expect(await screen.findByText(/viewer is now tenant_admin in tenant/)).toBeDefined();
    expect(await seriousViolations(container)).toEqual([]);

    // Try deleting while it still has a member -> 409 tenant_in_use -> enable force and delete.
    await user.click(await button("Delete tenant…"));
    const delDialog = await inDialog("Delete tenant");
    await paste(user, delDialog.getByLabelText("Type the tenant slug to confirm"), "delta");
    await user.click(delDialog.getByRole("button", { name: "Delete tenant" }));
    expect(await delDialog.findByText(/Could not delete the tenant/)).toBeDefined();

    await user.click(delDialog.getByLabelText("Force remove members and delete"));
    await user.click(delDialog.getByRole("button", { name: "Delete tenant" }));
    await screen.findByRole("heading", { level: 1, name: "Tenants" });
    await screen.findByRole("link", { name: "acme" });
    expect(screen.queryByRole("link", { name: "delta" })).toBeNull();
  });

  it("enforces D-0070 for tenant_admin and read-only isolation for tenant_viewer on Tenants pages", async () => {
    // 1. tenant_admin sees Tenants nav, manages existing members & member permissions, NEVER sees Add member or tenant settings/delete.
    const adminView = await renderAs("acme-admin", "/tenants/acme");
    await screen.findByRole("heading", { level: 1, name: "Tenant acme" });
    expect(await screen.findByText("acme-viewer")).toBeDefined();
    expect(screen.getByRole("link", { name: "Tenants" })).toBeDefined();
    expect(screen.queryByRole("link", { name: "Accounts" })).toBeNull();
    expect(screen.queryByLabelText("Add existing account")).toBeNull();
    expect(screen.queryByRole("button", { name: "Add tenant member" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Save tenant settings" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Delete tenant…" })).toBeNull();

    // Sees acme-viewer, changes role to tenant_editor, and opens member Permissions dialog.
    await adminView.user.selectOptions(
      await screen.findByLabelText("Role for acme-viewer"),
      "tenant_editor",
    );
    expect(await screen.findByText(/acme-viewer is now tenant_editor in tenant/)).toBeDefined();

    await adminView.user.click(await button("Permissions for acme-viewer"));
    const permDialog = await inDialog();
    expect(await permDialog.findByText("Zone & view permissions")).toBeDefined();
    await adminView.user.selectOptions(
      await permDialog.findByLabelText("Give access to the zone"),
      "tenant-001.example.net",
    );
    await adminView.user.click(permDialog.getByRole("button", { name: "Give access" }));
    expect(
      await screen.findByText(/acme-viewer is now viewer in tenant-001\.example\.net\./),
    ).toBeDefined();
    await adminView.user.click(permDialog.getByRole("button", { name: "Done" }));
    expect(await seriousViolations(adminView.container)).toEqual([]);
    adminView.unmount();

    // 2. tenant_viewer sees tenant read-only and NEVER requests /tenants/acme/members.
    const { transport } = transportModule;
    const memberCalls: string[] = [];
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      if (path.includes("/members")) memberCalls.push(path);
      return transport(path, init);
    });
    const viewerView = await renderAs("acme-viewer", "/tenants/acme");
    await screen.findByRole("heading", { level: 1, name: "Tenant acme" });
    await screen.findByText("Allowed zone suffixes");
    expect(screen.queryByRole("heading", { level: 2, name: "Members" })).toBeNull();
    expect(memberCalls).toEqual([]);
    expect(await seriousViolations(viewerView.container)).toEqual([]);
    viewerView.unmount();

    // 3. Non-tenant user (editor) does not see Tenants nav and /tenants renders Page not found.
    const outsider = await renderAs("editor", "/tenants");
    await screen.findByRole("heading", { level: 1, name: "Page not found" });
    expect(screen.queryByRole("link", { name: "Tenants" })).toBeNull();
    outsider.unmount();
  });

  it("allows tenant_admin to create zones inside allowed suffixes and enforces suffix/quota errors", async () => {
    const { user, container } = await renderAs("acme-admin", "/zones/new");
    await screen.findByRole("heading", { level: 1, name: "New zone" });

    // Tenant dropdown pre-selects acme.
    expect((await screen.findByLabelText<HTMLSelectElement>("Tenant")).value).toBe("acme");

    // Forbidden suffix fails with zone_suffix_forbidden.
    await paste(user, screen.getByLabelText("Zone name"), "forbidden.other.org");
    await paste(user, screen.getByLabelText("Name servers"), "ns1.example.net");
    await paste(user, screen.getByLabelText("Contact"), "hostmaster@example.net");
    await user.click(await button("Create zone"));
    expect(await screen.findByText(/Could not create the zone/)).toBeDefined();

    // Allowed suffix succeeds!
    await user.clear(screen.getByLabelText("Zone name"));
    await paste(user, screen.getByLabelText("Zone name"), "app.tenant-001.example.net");
    await user.click(await button("Create zone"));
    await screen.findByRole("heading", {
      level: 1,
      name: "app.tenant-001.example.net Records",
    });
    expect(await seriousViolations(container)).toEqual([]);
  });

  it("supports granular views, record groups, and capability constraints when creating API tokens", async () => {
    const { user, container } = await renderAs("admin", "/account");
    await screen.findByRole("heading", { level: 1, name: "Your account" });

    // 1. Token with explicit views disables whole-zone capabilities except Bind record groups.
    await user.click(await button("New token"));
    const dialog = await inDialog("New API token");
    await paste(user, dialog.getByLabelText("Name"), "view-scoped");
    await user.selectOptions(dialog.getByLabelText("Role"), "editor");
    await paste(user, dialog.getByLabelText("Zone names"), "example.net");
    await user.click(dialog.getByRole("button", { name: "Add view restriction" }));
    await paste(user, dialog.getByLabelText("Zone for views 1"), "example.net");
    await paste(user, dialog.getByLabelText("Allowed views 1"), "@default, internal");

    expect(dialog.getByLabelText<HTMLInputElement>("Manage DNSSEC").disabled).toBe(true);
    expect(dialog.getByLabelText<HTMLInputElement>("Manage views").disabled).toBe(true);
    expect(dialog.getByLabelText<HTMLInputElement>("Bind record groups").disabled).toBe(false);
    await user.click(dialog.getByLabelText("Bind record groups"));
    await user.click(dialog.getByLabelText("Specific record groups"));
    await paste(user, dialog.getByLabelText("Record group names"), "std-site-01");

    await user.click(dialog.getByRole("button", { name: "Create token" }));
    const secretDialog = await inDialog();
    await user.click(secretDialog.getByRole("button", { name: "I have copied it" }));

    // Verify table renders views, record groups, and capability scopes.
    expect(await screen.findByText("view-scoped")).toBeDefined();
    expect(screen.getByText(/Views:/)).toBeDefined();
    expect(screen.getByText(/Record groups:/)).toBeDefined();
    expect(screen.getByText(/Capabilities: manage_groups_binding/)).toBeDefined();
    expect(await seriousViolations(container)).toEqual([]);
  });

  it("isolates @default when default_view_role is null, auto-opens first permitted view, and enforces per-view role", async () => {
    // Prepare a second named view "partner" on example.net, and grant viewer explicit-only access:
    // @default = none, internal = viewer, partner = editor.
    await api.login("admin", simulatedPassword);
    await api.createView("example.net", {
      name: "partner",
      priority: 20,
      networks: ["198.51.100.0/24"],
      countries: [],
    });
    const curPerm = await api.getPermission("viewer", "example.net", new AbortController().signal);
    await api.setPermission(
      "viewer",
      "example.net",
      {
        role: "none",
        views_mode: "explicit",
        views: [
          { view: "@default", role: "none" },
          { view: "internal", role: "viewer" },
          { view: "partner", role: "editor" },
        ],
      },
      curPerm,
    );

    // Spy on transport to prove /rrsets is NEVER requested without ?view= !
    const { transport } = transportModule;
    const rrsetCalls: string[] = [];
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      if (path.startsWith("/api/v1/zones/example.net/rrsets")) rrsetCalls.push(path);
      return transport(path, init);
    });

    const { user, router, container } = await renderAs("viewer", "/zones/example.net");
    await screen.findByRole("table", { name: "Record sets" });

    // Auto-redirected to first permitted view ("internal") with zero calls to @default!
    await waitFor(() => {
      expect(router.state.location.search).toBe("?view=internal");
    });
    expect(rrsetCalls.length).toBeGreaterThan(0);
    expect(rrsetCalls.every((p) => p.includes("view=internal"))).toBe(true);

    // View selector MUST NOT offer "Default".
    const selector = await screen.findByLabelText<HTMLSelectElement>("View");
    const values = within(selector)
      .getAllByRole("option")
      .map((o) => o.getAttribute("value"));
    expect(values).not.toContain("");
    expect(values).toEqual(["internal", "partner"]);

    // In "internal" (view.role === "viewer"): read-only, no Add/Edit/Delete, no Default view badge.
    expect(screen.queryByRole("button", { name: "Add record set" })).toBeNull();
    expect(screen.queryByText("Default view")).toBeNull();

    // Switch to "partner" (view.role === "editor"): Add record set IS shown!
    await user.selectOptions(selector, "partner");
    expect(await screen.findByRole("button", { name: "Add record set" })).toBeDefined();

    // History tab also passes ?view=internal and omits Default from View selector.
    await user.click(screen.getByRole("link", { name: "History" }));
    await screen.findByRole("heading", { level: 1, name: "example.net History" });
    const histViewSelect = await screen.findByLabelText<HTMLSelectElement>("View");
    const histValues = within(histViewSelect)
      .getAllByRole("option")
      .map((o) => o.getAttribute("value"));
    expect(histValues).not.toContain("");
    expect(await seriousViolations(container)).toEqual([]);
  });

  it("gates DNSSEC, Views, TSIG keys, and Settings by granular zone.capabilities", async () => {
    await api.login("admin", simulatedPassword);
    const curPerm = await api.getPermission("editor", "example.net", new AbortController().signal);
    // Grant manage_dnssec + manage_views + manage_options, revoke manage_tsig.
    await api.setPermission(
      "editor",
      "example.net",
      {
        role: "editor",
        capabilities: {
          manage_dnssec: true,
          manage_views: true,
          manage_transfers: false,
          manage_tsig: false,
          manage_groups_binding: false,
          manage_generate: false,
          manage_options: true,
        },
      },
      curPerm,
    );

    // 1. ViewsPage shows New view because manage_views is true.
    const views = await renderAs("editor", "/zones/example.net/views");
    expect(await button("New view")).toBeDefined();
    // TSIG keys tab is hidden because manage_tsig is false.
    expect(screen.queryByRole("link", { name: "TSIG keys" })).toBeNull();
    // Settings tab IS visible because manage_options is true.
    expect(screen.getByRole("link", { name: "Settings" })).toBeDefined();
    views.unmount();

    // 2. DnssecPage shows DNSSEC actions because manage_dnssec is true.
    const dnssec = await renderAs("editor", "/zones/example.net/dnssec");
    expect(await button("Turn DNSSEC off")).toBeDefined();
    dnssec.unmount();

    // 3. SettingsPage opens (manage_options: true), hides Record groups (!manage_groups_binding),
    // hides Transfers (!manage_transfers), and hides Delete zone (!canManageZone).
    const settings = await renderAs("editor", "/zones/example.net/settings");
    await screen.findByRole("heading", { level: 1, name: "example.net Settings" });
    expect(screen.queryByRole("heading", { level: 2, name: "Record groups" })).toBeNull();
    expect(screen.queryByRole("heading", { level: 2, name: "Zone transfers" })).toBeNull();
    expect(screen.queryByRole("heading", { level: 2, name: "Delete the zone" })).toBeNull();
    expect(screen.queryByRole("heading", { level: 2, name: "Tenant assignment" })).toBeNull();
    settings.unmount();

    // 4. Direct navigation to /tsig-keys returns Page not found when manage_tsig is false.
    const tsig = await renderAs("editor", "/zones/example.net/tsig-keys");
    await screen.findByRole("heading", { level: 1, name: "Page not found" });
    tsig.unmount();
  });

  it("enforces viewer, editor, and group_admin roles on Record Group pages", async () => {
    // Grant editor role "editor" on std-site-01 and "group_admin" on mail-common.
    await api.login("admin", simulatedPassword);
    const stdPerm = await api.getGroupPermission(
      "editor",
      "std-site-01",
      new AbortController().signal,
    );
    await api.setGroupPermission("editor", "std-site-01", "editor", stdPerm);
    const mailPerm = await api.getGroupPermission(
      "editor",
      "mail-common",
      new AbortController().signal,
    );
    await api.setGroupPermission("editor", "mail-common", "group_admin", mailPerm);

    // 1. editor role on std-site-01: CAN add/edit records, CANNOT open Settings.
    const edGroup = await renderAs("editor", "/record-groups/std-site-01");
    expect(await button("Add record set")).toBeDefined();
    expect(screen.queryByRole("link", { name: "Settings" })).toBeNull();
    edGroup.unmount();

    const edSettings = await renderAs("editor", "/record-groups/std-site-01/settings");
    await screen.findByRole("heading", { level: 1, name: "Page not found" });
    edSettings.unmount();

    // 2. group_admin role on mail-common: CAN open Settings and save metadata, NO Tenant assignment.
    const gaSettings = await renderAs("editor", "/record-groups/mail-common/settings");
    await screen.findByRole("heading", { level: 1, name: "mail-common Settings" });
    expect(await screen.findByRole("button", { name: "Delete record group…" })).toBeDefined();
    expect(screen.queryByRole("heading", { level: 2, name: "Tenant assignment" })).toBeNull();
    await paste(
      gaSettings.user,
      await screen.findByLabelText("Description"),
      " updated by group_admin",
    );
    await gaSettings.user.click(await button("Save settings"));
    expect(await screen.findByText("Record group settings saved.")).toBeDefined();
    expect(await seriousViolations(gaSettings.container)).toEqual([]);
    gaSettings.unmount();
  });

  it("fails closed for named views while listViews is loading or failing (effectiveViewRole, RecordsPage, HistoryPage)", async () => {
    await api.login("editor", simulatedPassword);
    const zone = await api.zone("example.net", new AbortController().signal);
    // Unit check: effectiveViewRole returns null (fail-closed) when named viewRole is undefined,
    // even if zone.role is editor/administrator.
    expect(effectiveViewRole(zone, "internal", undefined)).toBeNull();
    expect(effectiveViewRole({ ...zone, role: "administrator" }, "internal", undefined)).toBeNull();
    expect(effectiveViewRole(zone, "internal", "viewer")).toBe("viewer");
    expect(effectiveViewRole(zone, "internal", "editor")).toBe("editor");

    // When GET /views fails with 503 on a named view, RecordsPage and HistoryPage stay read-only (fail-closed).
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      if (path === "/api/v1/zones/example.net/views") {
        return new Response(
          JSON.stringify({
            type: "about:blank",
            title: "Service Unavailable",
            status: 503,
            code: "storage_unavailable",
            detail: "Temporary view metadata error.",
          }),
          { status: 503, headers: { "Content-Type": "application/problem+json" } },
        );
      }
      return transport(path, init);
    });

    const rec = await renderAs("editor", "/zones/example.net?view=internal");
    await screen.findByRole("table", { name: "Record sets" });
    expect(screen.queryByRole("button", { name: "Add record set" })).toBeNull();
    expect(screen.queryByRole("button", { name: /^Edit / })).toBeNull();
    rec.unmount();

    const hist = await renderAs("editor", "/zones/example.net/history?view=internal");
    await screen.findByRole("heading", { level: 1, name: "example.net History" });
    expect(screen.queryByRole("button", { name: /^Undo this batch/ })).toBeNull();
    hist.unmount();
  });

  it("preserves draft on 412 version_conflict in ZonePermissionEditor, protects custom capabilities from simpleSwitch, and disables All views when role=none", async () => {
    const { user } = await renderAs("admin", "/users/editor");
    await screen.findByRole("heading", { level: 1, name: "Account editor" });

    // Open Configure for example.net and check Manage views.
    await user.click(await button("Configure example.net"));
    const panel = await screen.findByRole("region", { name: "Configure example.net" });
    await user.click(within(panel).getByLabelText("Manage views"));

    // Simulate concurrent edit on the server -> version advances.
    const current = await api.getPermission("editor", "example.net", new AbortController().signal);
    await api.setPermission(
      "editor",
      "example.net",
      {
        role: "editor",
        capabilities: {
          manage_dnssec: true,
          manage_views: false,
          manage_transfers: false,
          manage_tsig: true,
          manage_groups_binding: true,
          manage_generate: false,
          manage_options: false,
        },
      },
      current,
    );

    // Save -> 412 conflict displays current server state while preserving typed draft!
    await user.click(within(panel).getByRole("button", { name: "Save permissions" }));
    expect(await within(panel).findByText("Could not save the permissions")).toBeDefined();
    expect(within(panel).getByText("Current role on server")).toBeDefined();
    expect(within(panel).getByLabelText<HTMLInputElement>("Manage views").checked).toBe(true);

    // Read current version and save again without losing draft -> succeeds!
    await user.click(within(panel).getByRole("button", { name: "Read what is there now" }));
    expect(within(panel).getByLabelText<HTMLInputElement>("Manage views").checked).toBe(true);
    await user.click(within(panel).getByRole("button", { name: "Save permissions" }));
    expect(
      await screen.findByText(/Granular permissions for editor in example\.net saved\./),
    ).toBeDefined();

    // Custom capability (manage_views: true) hides quick "Make viewer in example.net" so custom caps are never silently wiped.
    expect(screen.queryByRole("button", { name: "Make viewer in example.net" })).toBeNull();

    // Re-open Configure: validate underscore view name acceptance, "default" rejection, and disabled All views when role=none.
    await user.click(await button("Configure example.net"));
    const panel2 = await screen.findByRole("region", { name: "Configure example.net" });
    await user.selectOptions(within(panel2).getByLabelText("Base role"), "none");
    expect(within(panel2).getByLabelText<HTMLInputElement>("All views").disabled).toBe(true);

    await paste(user, within(panel2).getByLabelText("Add named view"), "default");
    await user.click(within(panel2).getByRole("button", { name: "Add view" }));
    expect(
      within(panel2).getByText("The name default is reserved for the default view."),
    ).toBeDefined();

    await user.clear(within(panel2).getByLabelText("Add named view"));
    await paste(user, within(panel2).getByLabelText("Add named view"), "corp_east");
    await user.click(within(panel2).getByRole("button", { name: "Add view" }));
    expect(within(panel2).getByLabelText("Role for view corp_east")).toBeDefined();
  });

  it("accepts underscore tenant slugs and avoids free-text fallback in empty tenant member permissions dialog", async () => {
    const { user } = await renderAs("admin", "/tenants");
    await user.click(await button("New tenant"));
    const dialog = await inDialog("New tenant");
    await paste(user, dialog.getByLabelText("Slug"), "corp_west");
    await paste(user, dialog.getByLabelText("Name"), "Corp West");
    await user.click(dialog.getByRole("button", { name: "Create tenant" }));
    await screen.findByRole("heading", { level: 1, name: "Tenant corp_west" });

    // Add viewer and open Permissions dialog on an empty tenant (0 zones, 0 groups) -> no free text fields.
    await paste(user, await screen.findByLabelText("Add existing account"), "viewer");
    await user.click(await button("Add tenant member"));
    await screen.findByText(/viewer is now tenant_viewer in tenant/);
    await user.click(await button("Permissions for viewer"));
    const permDialog = await inDialog();
    expect(await permDialog.findByText("No zones are assigned to this tenant yet.")).toBeDefined();
    expect(
      await permDialog.findByText("No record groups are assigned to this tenant yet."),
    ).toBeDefined();
    expect(permDialog.queryByLabelText("Give access to the zone")).toBeNull();
    expect(permDialog.queryByLabelText("Record group")).toBeNull();
  });

  it("enforces strict @default isolation on Show inherited, empty accessible_views, CatalogMembersSection, and SettingsPage Import", async () => {
    // 1. Grant editor explicit-only access on example.net (@default: none, internal: viewer, manage_options: true)
    // and check RecordsPage hides Show inherited (since internal has no groups) and SettingsPage hides Import records.
    await api.login("admin", simulatedPassword);
    const curPerm = await api.getPermission("editor", "example.net", new AbortController().signal);
    await api.setPermission(
      "editor",
      "example.net",
      {
        role: "editor",
        views_mode: "explicit",
        views: [
          { view: "@default", role: "none" },
          { view: "internal", role: "viewer" },
        ],
        capabilities: {
          manage_dnssec: false,
          manage_views: false,
          manage_transfers: false,
          manage_tsig: false,
          manage_groups_binding: false,
          manage_generate: false,
          manage_options: true,
        },
      },
      curPerm,
    );

    const rec = await renderAs("editor", "/zones/example.net");
    await screen.findByRole("table", { name: "Record sets" });
    expect(screen.queryByLabelText("Show inherited")).toBeNull();
    rec.unmount();

    const settings = await renderAs("editor", "/zones/example.net/settings");
    await screen.findByRole("heading", { level: 1, name: "example.net Settings" });
    expect(await screen.findByRole("button", { name: "Export BIND zone file" })).toBeDefined();
    expect(screen.queryByRole("button", { name: "Import records" })).toBeNull();
    expect(screen.queryByLabelText("Import format")).toBeNull();
    settings.unmount();

    // 2. When default_view_role === null AND accessible_views === [], RecordsPage and HistoryPage fire ZERO /rrsets or /history requests.
    const { transport } = transportModule;
    const forbiddenCalls: string[] = [];
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      if (path === "/api/v1/zones/example.net") {
        const res = await transport(path, init);
        const body = (await res.json()) as Record<string, unknown>;
        return Response.json({
          ...body,
          default_view_role: null,
          accessible_views: [],
        });
      }
      if (path === "/api/v1/zones/example.net/views") {
        return Response.json({ items: [] });
      }
      if (
        path.startsWith("/api/v1/zones/example.net/rrsets") ||
        path.startsWith("/api/v1/zones/example.net/history")
      ) {
        forbiddenCalls.push(path);
      }
      return transport(path, init);
    });

    const emptyRec = await renderAs("editor", "/zones/example.net");
    expect(
      await screen.findByText("No accessible views are configured for your account in this zone."),
    ).toBeDefined();
    emptyRec.unmount();

    const emptyHist = await renderAs("editor", "/zones/example.net/history");
    expect(
      await screen.findByText("No accessible views are configured for your account in this zone."),
    ).toBeDefined();
    emptyHist.unmount();
    expect(forbiddenCalls).toEqual([]);
    vi.restoreAllMocks();

    // 3. Catalog zone with default_view_role === null must NOT call GET /catalog-members on TransfersPage.
    await api.login("admin", simulatedPassword);
    await api.createZones({
      names: ["cat-isolated.example"],
      kind: "catalog",
      nameservers: ["ns1.example.net."],
      contact: "hostmaster.example.net.",
    });
    const catalogCalls: string[] = [];
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      if (path === "/api/v1/zones/cat-isolated.example") {
        const res = await transport(path, init);
        const body = (await res.json()) as Record<string, unknown>;
        return Response.json({
          ...body,
          default_view_role: null,
          accessible_views: [],
        });
      }
      if (path.includes("/catalog-members")) {
        catalogCalls.push(path);
      }
      return transport(path, init);
    });

    const catTransfers = await renderAs("admin", "/zones/cat-isolated.example/transfers");
    expect(await screen.findByText("Default view access required")).toBeDefined();
    expect(catalogCalls).toEqual([]);
    catTransfers.unmount();
  });
});
