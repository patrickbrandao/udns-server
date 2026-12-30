import { screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { api } from "../../api/client";
import * as transportModule from "../../api/transport";
import { scenario } from "../../mock/scenario";
import { simulatedPassword } from "../../mock/state";
import { seriousViolations } from "../../test/axe";
import { paste, renderAs } from "../../test/render";
import { plain } from "../../untrusted";

const button = (name: string | RegExp) => screen.findByRole("button", { name });
const inDialog = async (name?: string) =>
  within(await screen.findByRole("dialog", name === undefined ? {} : { name }));

describe("record groups list page", () => {
  it("lists groups with counts and search, creates a group, and enforces validation/409", async () => {
    const { user, container } = await renderAs("admin", "/record-groups");
    expect(await screen.findByRole("heading", { level: 1, name: "Record groups" })).toBeDefined();
    const table = await screen.findByRole("table", { name: "Record groups" });
    expect(within(table).getByRole("link", { name: "std-site-01" })).toBeDefined();
    expect(within(table).getByRole("link", { name: "mail-common" })).toBeDefined();
    expect(await seriousViolations(container)).toEqual([]);

    // Search filters groups by name/description.
    await paste(user, screen.getByLabelText("Find a record group"), "mail");
    await waitFor(() => {
      expect(screen.queryByRole("link", { name: "std-site-01" })).toBeNull();
    });
    expect(await screen.findByRole("link", { name: "mail-common" })).toBeDefined();

    // Open New record group dialog, verify validation & duplicate 409, then create.
    await user.click(await button("New record group"));
    const dialog = await inDialog("New record group");
    await user.click(dialog.getByRole("button", { name: "Create record group" }));
    expect(dialog.getByText("Enter a group name.")).toBeDefined();

    await paste(user, dialog.getByLabelText("Name"), "Bad_Name!");
    await user.click(dialog.getByRole("button", { name: "Create record group" }));
    expect(dialog.getByText(/Must start with a lowercase letter or digit/)).toBeDefined();

    await user.clear(dialog.getByLabelText("Name"));
    await paste(user, dialog.getByLabelText("Name"), "std-site-01");
    await user.click(dialog.getByRole("button", { name: "Create record group" }));
    expect(await dialog.findByText("A record group with this name already exists.")).toBeDefined();

    await user.clear(dialog.getByLabelText("Name"));
    await paste(user, dialog.getByLabelText("Name"), "cdn-edge");
    await paste(user, dialog.getByLabelText("Description"), "Shared CDN edge endpoints");
    await user.click(dialog.getByLabelText("Allow apex NS records (@ NS)"));
    await user.click(dialog.getByLabelText("Start disabled"));
    await user.click(dialog.getByRole("button", { name: "Create record group" }));

    expect(
      await screen.findByRole("heading", { level: 1, name: "cdn-edge Records" }),
    ).toBeDefined();
    expect(await screen.findByText("This record group is disabled")).toBeDefined();
    expect(screen.getByText("Allowed")).toBeDefined();
  });

  it("hides create controls from editors and viewers and handles zero-zone 403 gracefully", async () => {
    for (const role of ["editor", "viewer"] as const) {
      const { container, unmount } = await renderAs(role, "/record-groups");
      await screen.findByRole("link", { name: "std-site-01" });
      expect(screen.queryByRole("button", { name: "New record group" })).toBeNull();
      expect(await seriousViolations(container)).toEqual([]);
      unmount();
    }

    // Account with zero zones sees a friendly notice when GET /record-groups returns 403.
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      if (path.startsWith("/api/v1/record-groups") && (init.method ?? "GET") === "GET") {
        return new Response(
          JSON.stringify({
            type: "about:blank",
            title: "Forbidden",
            status: 403,
            code: "forbidden",
            detail: "You do not have access to record groups.",
          }),
          { status: 403, headers: { "Content-Type": "application/problem+json" } },
        );
      }
      return transport(path, init);
    });
    await renderAs("viewer", "/record-groups");
    expect(await screen.findByText("No zone access")).toBeDefined();
  });
});

describe("record group detail tabs", () => {
  it("edits group records with merge, {{zone}} hint, dry-run impact preview, 422 apex NS, and 412 conflict", async () => {
    const { user, container } = await renderAs("admin", "/record-groups/std-site-01");
    expect(
      await screen.findByRole("heading", { level: 1, name: "std-site-01 Records" }),
    ).toBeDefined();
    expect(await screen.findByText("192.0.2.51")).toBeDefined();
    expect(screen.getByText("Merge")).toBeDefined();
    expect(await seriousViolations(container)).toEqual([]);

    // Singleton types (CNAME, DNAME) disable the Merge checkbox.
    await user.click(await button("Add record set"));
    let form = await inDialog("New record set");
    expect(form.getAllByText(/\{\{zone\}\}/).length).toBeGreaterThan(0);
    await user.selectOptions(form.getByLabelText("Type"), "CNAME");
    const mergeBox = form.getByLabelText<HTMLInputElement>("Merge with higher-precedence records");
    expect(mergeBox.disabled).toBe(true);
    expect(mergeBox.checked).toBe(false);

    // Adding a TXT record with merge=true works and keeps {{zone}}.
    await user.selectOptions(form.getByLabelText("Type"), "TXT");
    expect(
      form.getByLabelText<HTMLInputElement>("Merge with higher-precedence records").disabled,
    ).toBe(false);
    await paste(user, form.getByLabelText("Name"), "verify");
    await paste(user, form.getByLabelText("Text"), "site-verify={{zone}}");
    await user.click(form.getByLabelText("Merge with higher-precedence records"));
    await user.click(form.getByRole("button", { name: "Add to pending changes" }));

    // Open impact preview (dry_run=true) and inspect impacted_zones_count & visible zones.
    await user.click(await button("Preview impact"));
    let review = await inDialog("Review & preview impact");
    expect(await review.findByText("Impact preview: 2 linked zones and views")).toBeDefined();
    expect(review.getByText("shop.example.com")).toBeDefined();
    expect(review.getByText("tenant-001.example.net")).toBeDefined();
    expect(await seriousViolations(container)).toEqual([]);

    // Save the change.
    await user.click(review.getByRole("button", { name: "Save 1 change" }));
    expect(await screen.findByText("1 change saved.")).toBeDefined();
    expect(await screen.findByText('"site-verify={{zone}}"')).toBeDefined();

    // Apex NS (@ NS) is rejected when allow_apex_ns=false (422 group_apex_ns_forbidden in dry-run).
    await user.click(await button("Add record set"));
    form = await inDialog("New record set");
    await paste(user, form.getByLabelText("Name"), "@");
    await user.selectOptions(form.getByLabelText("Type"), "NS");
    expect(form.getByText("Apex NS protection is active")).toBeDefined();
    await paste(user, form.getByLabelText("Name server"), "ns9.example.net.");
    await user.click(form.getByRole("button", { name: "Add to pending changes" }));
    await user.click(await button("Preview impact"));
    review = await inDialog("Review & preview impact");
    expect(await review.findByText(/Apex NS records/)).toBeDefined();
    expect(review.getByRole<HTMLButtonElement>("button", { name: "Save 1 change" }).disabled).toBe(
      true,
    );
    await user.click(review.getByRole("button", { name: "Undo the change to @ NS" }));
    await user.click(review.getByRole("button", { name: "Close" }));

    // 412 conflict resolution side-by-side.
    await user.click(await button("Edit www A"));
    form = await inDialog("Edit www A");
    await user.clear(form.getByLabelText("TTL"));
    await paste(user, form.getByLabelText("TTL"), "180");
    await user.click(form.getByRole("button", { name: "Add to pending changes" }));
    scenario.set({ conflictNext: true });
    await user.click(await button("Save changes"));
    review = await inDialog("Review & preview impact");
    expect(await review.findByText(/One change needs a decision/)).toBeDefined();
    await user.click(review.getByRole("button", { name: "Use your value of www A" }));
    await user.click(review.getByRole("button", { name: "Save 1 change" }));
    expect(await screen.findByText("1 change saved.")).toBeDefined();
  });

  it("enforces read-only Records and History for editors/viewers and D-0067 zone visibility", async () => {
    const { container, unmount } = await renderAs("editor", "/record-groups/std-site-01");
    await screen.findByText("192.0.2.51");
    expect(screen.queryByRole("button", { name: "Add record set" })).toBeNull();
    expect(screen.queryByRole("button", { name: /^Edit / })).toBeNull();
    expect(screen.queryByRole("link", { name: "Settings" })).toBeNull();
    expect(await seriousViolations(container)).toEqual([]);
    unmount();

    // Editor on Linked zones sees only shop.example.com (tenant-001.example.net is hidden per D-0067 / F19 non-leakage)
    // and CAN attach/detach editable zones.
    const edZones = await renderAs("editor", "/record-groups/std-site-01/zones");
    expect(await screen.findByRole("link", { name: "shop.example.com" })).toBeDefined();
    expect(screen.queryByRole("link", { name: "tenant-001.example.net" })).toBeNull();
    expect(screen.queryByText(/in zones you cannot see/)).toBeNull();
    expect(await screen.findByRole("button", { name: "Attach to zones" })).toBeDefined();
    expect(await screen.findByRole("button", { name: "Detach shop.example.com" })).toBeDefined();
    expect(await seriousViolations(edZones.container)).toEqual([]);
    edZones.unmount();

    // Viewer on Linked zones sees NO attach/detach controls.
    const vwZones = await renderAs("viewer", "/record-groups/std-site-01/zones");
    await screen.findByRole("heading", { level: 1, name: "std-site-01 Linked zones" });
    expect(screen.queryByRole("button", { name: "Attach to zones" })).toBeNull();
    expect(screen.queryByRole("button", { name: /^Detach/ })).toBeNull();
    expect(await seriousViolations(vwZones.container)).toEqual([]);
    vwZones.unmount();

    // Viewer on History sees timeline read-only.
    const vwHist = await renderAs("viewer", "/record-groups/std-site-01/history");
    await screen.findByRole("heading", { level: 1, name: "std-site-01 History" });
    expect(screen.queryByRole("button", { name: /^Undo this batch/ })).toBeNull();
    expect(await seriousViolations(vwHist.container)).toEqual([]);
  });

  it("supports bulk attach (with duplicate error) and bulk detach with materialize=true", async () => {
    const { user, container } = await renderAs("admin", "/record-groups/std-site-01/zones");
    await screen.findByRole("link", { name: "shop.example.com" });

    // Attach dialog: duplicate group error when attaching to already-linked shop.example.com.
    await user.click(await button("Attach to zones"));
    let dialog = await inDialog("Attach record group to zones");
    await paste(user, dialog.getByLabelText("Filter zones"), "shop.example.com");
    await user.click(await dialog.findByLabelText(/shop\.example\.com/));
    await user.click(dialog.getByRole("button", { name: "Attach to zone" }));
    expect(await dialog.findByText(/already attached/i)).toBeDefined();

    // Attach to example.net and example.org at position 0.
    await user.click(dialog.getByLabelText(/shop\.example\.com/));
    await user.clear(dialog.getByLabelText("Filter zones"));
    await paste(user, dialog.getByLabelText("Filter zones"), "example.");
    await user.click(await dialog.findByLabelText("example.net"));
    await user.click(await dialog.findByLabelText("example.org"));
    await paste(user, dialog.getByLabelText("Position (optional, 0–31)"), "0");
    await user.click(dialog.getByRole("button", { name: "Attach to 2 zones" }));
    expect(await screen.findByText("Attached record group to 2 targets.")).toBeDefined();
    expect(await screen.findByRole("link", { name: "example.net" })).toBeDefined();
    expect(await screen.findByRole("link", { name: "example.org" })).toBeDefined();
    expect(await seriousViolations(container)).toEqual([]);

    // Bulk select shop.example.com and detach with materialize=true.
    await user.click(await screen.findByLabelText("Select shop.example.com"));
    await user.click(await button("Detach selected"));
    dialog = await inDialog("Detach record group");
    await user.click(dialog.getByLabelText("Materialize records into target zones"));
    await user.click(dialog.getByRole("button", { name: "Detach and materialize" }));
    expect(
      await screen.findByText("Detached and materialized records into 1 target."),
    ).toBeDefined();

    // Verify www A and _dmarc TXT were materialized as direct RRsets in shop.example.com!
    const { items } = await api.rrsets(
      "shop.example.com",
      { includeInherited: false },
      null,
      new AbortController().signal,
    );
    expect(
      items.some((r) => r.type === "A" && r.records.some((rec) => plain(rec) === "192.0.2.51")),
    ).toBe(true);
    expect(
      items.some(
        (r) =>
          r.type === "TXT" &&
          r.records.some((rec) => plain(rec).includes("dmarc@shop.example.com")),
      ),
    ).toBe(true);
  });

  it("shows group history, previews restoration impact, and restores a set", async () => {
    const { user, container } = await renderAs("admin", "/record-groups/std-site-01/history");
    expect(
      await screen.findByRole("heading", { level: 1, name: "std-site-01 History" }),
    ).toBeDefined();
    const [show] = await screen.findAllByRole("button", { name: /^Show \d+ change/ });
    await user.click(show as Element);
    await user.click(await button(/^Restore the previous value of www A/));
    const dialog = await inDialog("Restore a record set");
    expect(await dialog.findByText("Impact preview: 2 linked zones and views")).toBeDefined();
    expect(dialog.getByText("192.0.2.50")).toBeDefined();
    expect(await seriousViolations(container)).toEqual([]);

    await user.click(dialog.getByRole("button", { name: "Restore 1 set" }));
    expect(await screen.findByText("Restored as a new change.")).toBeDefined();
  });

  it("updates metadata with 412 conflict recovery and deletes in-use group via force=true", async () => {
    const { user, container } = await renderAs("admin", "/record-groups/std-site-01/settings");
    expect(
      await screen.findByRole("heading", { level: 1, name: "std-site-01 Settings" }),
    ).toBeDefined();
    expect(await seriousViolations(container)).toEqual([]);

    // Trigger 412 conflict while editing description.
    const descField = await screen.findByLabelText("Description");
    await user.clear(descField);
    await paste(user, descField, "My updated description");
    const current = await api.getRecordGroup("std-site-01", new AbortController().signal);
    await api.updateRecordGroup(current, { allow_apex_ns: true });

    await user.click(await button("Save settings"));
    expect(await screen.findByText("Could not save record group settings")).toBeDefined();
    expect(screen.getByText("Current apex NS")).toBeDefined();
    await user.click(await button("Read what is there now"));
    expect(screen.getByLabelText<HTMLInputElement>("Description").value).toBe(
      "My updated description",
    );
    await user.click(await button("Save settings"));
    expect(await screen.findByText("Record group settings saved.")).toBeDefined();

    // Delete in-use group: first try without force -> 409 group_in_use; then check Force and delete!
    await user.click(await button("Delete record group…"));
    const dialog = await inDialog("Delete record group");
    expect(dialog.getByText("Record group is in use")).toBeDefined();
    await paste(user, dialog.getByLabelText("Type std-site-01 to confirm"), "std-site-01");
    await user.click(dialog.getByRole("button", { name: "Delete record group" }));
    expect(await dialog.findByText("Could not delete the record group")).toBeDefined();
    expect(dialog.getByText("shop.example.com")).toBeDefined();

    await user.click(dialog.getByLabelText("Force detach and delete"));
    await user.click(dialog.getByRole("button", { name: "Force detach and delete" }));
    expect(await screen.findByText(/Record group std-site-01 deleted\./)).toBeDefined();
    expect(await screen.findByRole("heading", { level: 1, name: "Record groups" })).toBeDefined();
  });

  it("shows not found page for unknown record group", async () => {
    await renderAs("admin", "/record-groups/missing-group");
    expect(
      await screen.findByRole("heading", { level: 1, name: "Record group not found" }),
    ).toBeDefined();
    expect(screen.getByRole("link", { name: "Go to record groups" })).toBeDefined();
  });
});

describe("zone and views record group integration", () => {
  it("shows inherited group records, filters by origin, falls back on 403, and overrides locally with override_groups", async () => {
    // Also attach mail-common to shop.example.com so @ TXT merges both groups!
    await api.login("admin", simulatedPassword);
    await api.attachRecordGroup("mail-common", { targets: [{ zone: "shop.example.com" }] });

    const { user, container, unmount } = await renderAs("editor", "/zones/shop.example.com");
    await screen.findByRole("heading", { level: 1, name: "shop.example.com Records" });

    // Inherited records from std-site-01 and merged TXT from mail-common appear with badges.
    expect(await screen.findByText("192.0.2.51")).toBeDefined();
    expect(screen.getAllByText(/Group:\s*std-site-01/).length).toBeGreaterThan(0);
    expect(screen.getByText("Merged")).toBeDefined();
    expect(await seriousViolations(container)).toEqual([]);

    // Origin filter switches between Inherited and Direct cleanly.
    await user.selectOptions(screen.getByLabelText("Origin"), "inherited");
    expect(screen.queryByRole("button", { name: "Edit @ SOA" })).toBeNull();
    expect(screen.getByRole("button", { name: "Override locally www A" })).toBeDefined();
    await user.selectOptions(screen.getByLabelText("Origin"), "");

    // Override locally opens pre-filled RecordDialog and supports override_groups=true.
    await user.click(await button("Override locally www A"));
    const dialog = await inDialog("Override www A locally");
    expect(dialog.getByText("Creating a local override")).toBeDefined();
    await user.clear(dialog.getByLabelText("IPv4 address"));
    await paste(user, dialog.getByLabelText("IPv4 address"), "203.0.113.99");
    await user.click(dialog.getByLabelText("Override groups (block group merge)"));
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));

    // Toggling Show inherited off/on preserves pending changes!
    await user.click(screen.getByLabelText("Show inherited"));
    expect(screen.getByText("1 pending change")).toBeDefined();
    await user.click(screen.getByLabelText("Show inherited"));
    expect(screen.getByText("1 pending change")).toBeDefined();

    // Save local override -> direct record shows Overrides groups badge, group record shows Overridden.
    await user.click(await button("Save changes"));
    expect(await screen.findByText("1 change saved.")).toBeDefined();
    expect(await screen.findByText("203.0.113.99")).toBeDefined();
    expect(screen.getByText("Overrides groups")).toBeDefined();
    expect(screen.getByText("Overridden")).toBeDefined();

    // Graceful fallback when credential cannot use include_inherited=true.
    unmount();
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      if (path.includes("include_inherited=true")) {
        return new Response(
          JSON.stringify({
            type: "about:blank",
            title: "Forbidden",
            status: 403,
            code: "credential_not_accepted",
            detail: "Restricted token cannot read inherited record group entries.",
          }),
          { status: 403, headers: { "Content-Type": "application/problem+json" } },
        );
      }
      return transport(path, init);
    });
    const fallback = await renderAs("editor", "/zones/shop.example.com");
    expect(await fallback.findByText("Inherited records hidden")).toBeDefined();
    expect(await fallback.findByText("203.0.113.99")).toBeDefined();
  });

  it("manages and reorders zone record groups and materializes on detach in SettingsPage", async () => {
    const { user, container } = await renderAs("admin", "/zones/shop.example.com/settings");
    await screen.findByRole("heading", { level: 1, name: "shop.example.com Settings" });
    expect(await screen.findByRole("link", { name: "std-site-01" })).toBeDefined();

    // Add mail-common, move it up to position 0, and save.
    await user.selectOptions(await screen.findByLabelText("Add record group"), "mail-common");
    await user.click(await button("Add group"));
    await user.click(await button("Move up mail-common"));
    await user.click(await button("Save record groups"));
    expect(await screen.findByText("Zone record groups saved.")).toBeDefined();

    const updatedZone = await api.zone("shop.example.com", new AbortController().signal);
    expect(updatedZone.record_groups).toEqual(["mail-common", "std-site-01"]);
    expect(await seriousViolations(container)).toEqual([]);

    // Detach std-site-01 with materialize=true from SettingsPage.
    await user.click(await button("Detach std-site-01"));
    const dialog = await inDialog("Detach record group");
    await user.click(dialog.getByLabelText("Materialize records into this zone"));
    await user.click(dialog.getByRole("button", { name: "Detach and materialize" }));
    expect(
      await screen.findByText(/Detached std-site-01 and materialized its records/),
    ).toBeDefined();
  });

  it("attaches and reorders record groups on named views and shows group warnings in ViewsPage", async () => {
    const { user, container } = await renderAs("admin", "/zones/example.net/views");
    await screen.findByRole("table", { name: "Named views" });

    await user.click(await button("Edit view internal"));
    const dialog = await inDialog("Edit view internal");
    await user.selectOptions(await dialog.findByLabelText("Add record group"), "std-site-01");
    await user.click(dialog.getByRole("button", { name: "Add group" }));
    await user.selectOptions(await dialog.findByLabelText("Add record group"), "mail-common");
    await user.click(dialog.getByRole("button", { name: "Add group" }));
    await user.click(dialog.getByRole("button", { name: "Move up view group mail-common" }));
    await user.click(dialog.getByRole("button", { name: "Save view" }));
    expect(await screen.findByText(/View internal saved\./)).toBeDefined();

    const savedView = await api.getView("example.net", "internal", new AbortController().signal);
    expect(savedView.record_groups).toEqual(["mail-common", "std-site-01"]);
    expect(await screen.findByRole("link", { name: "mail-common" })).toBeDefined();
    expect(await screen.findByRole("link", { name: "std-site-01" })).toBeDefined();
    expect(await seriousViolations(container)).toEqual([]);
  });

  it("edits a direct RRset with merged_from via getRRset without materializing group records", async () => {
    // Create a direct @ TXT on shop.example.com and attach mail-common (which has merge=true @ TXT).
    await api.login("admin", simulatedPassword);
    await api.putRRset(
      "shop.example.com",
      "@",
      "TXT",
      { ttl: 300, records: ['"own-zone-txt"'] },
      null,
    );
    await api.attachRecordGroup("mail-common", { targets: [{ zone: "shop.example.com" }] });

    const { user, container } = await renderAs("editor", "/zones/shop.example.com");
    await screen.findByRole("table", { name: "Record sets" });
    expect(screen.getByText("Merged")).toBeDefined();
    expect(screen.getByText(/"v=spf1 include:mail\.example\.net ~all"/)).toBeDefined();

    // Bulk selection checkbox for a merged direct RRset is disabled to avoid accidental materialization.
    const selectMerged = screen.getByRole("checkbox", { name: "Select @ TXT" });
    expect((selectMerged as HTMLInputElement).disabled).toBe(true);

    // Spy on transport to verify GET /rrsets/@/TXT is called and POST /batches omits the group TXT.
    const { transport } = transportModule;
    const calls: { path: string; method?: string | undefined; body?: string | undefined }[] = [];
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      calls.push({
        path,
        method: init.method,
        body: typeof init.body === "string" ? init.body : undefined,
      });
      return transport(path, init);
    });

    await user.click(await button("Edit @ TXT"));
    const dialog = await inDialog("Edit @ TXT");
    expect(dialog.getByText("Merged group records are managed separately")).toBeDefined();
    expect(calls.some((c) => c.path === "/api/v1/zones/shop.example.com/rrsets/%40/TXT")).toBe(
      true,
    );
    // Only the direct TXT value is in the form, NOT the group's SPF value.
    const textInputs = dialog.getAllByLabelText<HTMLInputElement>("Text");
    expect(textInputs.some((el) => el.value.includes("own-zone-txt"))).toBe(true);
    expect(textInputs.some((el) => el.value.includes("include:mail.example.net"))).toBe(false);

    // Update TTL and save: batch payload must NOT contain the merged group's TXT record!
    await user.clear(dialog.getByLabelText("TTL"));
    await paste(user, dialog.getByLabelText("TTL"), "600");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));
    await user.click(await button("Save changes"));
    expect(await screen.findByText("1 change saved.")).toBeDefined();

    const batchCall = calls.find(
      (c) => c.method === "POST" && c.path.startsWith("/api/v1/zones/shop.example.com/batches"),
    );
    expect(batchCall?.body).toBeDefined();
    expect(batchCall?.body).toContain("own-zone-txt");
    expect(batchCall?.body).not.toContain("include:mail.example.net");

    // Verify stored direct @ TXT still does NOT have the group's SPF record materialized.
    const stored = await api.getRRset(
      "shop.example.com",
      "@",
      "TXT",
      undefined,
      new AbortController().signal,
    );
    expect(stored.records.some((r) => plain(r).includes("include:mail.example.net"))).toBe(false);
    expect(await seriousViolations(container)).toEqual([]);
  });

  it("classifies default-view records as Default view with Override locally in a named view with record groups", async () => {
    // Attach std-site-01 to example.net's internal named view.
    await api.login("admin", simulatedPassword);
    const internal = await api.getView("example.net", "internal", new AbortController().signal);
    await api.updateView("example.net", internal, {
      priority: internal.priority,
      networks: internal.networks,
      countries: internal.countries,
      private: internal.private,
      record_groups: ["std-site-01"],
    });

    const { user, container } = await renderAs("editor", "/zones/example.net?view=internal");
    await screen.findByRole("table", { name: "Record sets" });
    // Default-view records (e.g., www AAAA on example.net) show Default view badge and Override locally (NO Edit/Delete/Select).
    expect((await screen.findAllByText("Default view")).length).toBeGreaterThan(0);
    expect(screen.queryByRole("button", { name: "Edit www AAAA" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Delete www AAAA" })).toBeNull();
    expect(screen.queryByRole("checkbox", { name: "Select www AAAA" })).toBeNull();

    // Spy on POST /batches to prove Override locally creates a view override with version: null (NOT default zone's version).
    const { transport } = transportModule;
    let sentBatchBody: string | undefined;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      if (init.method === "POST" && path.includes("/batches?view=internal")) {
        sentBatchBody = typeof init.body === "string" ? init.body : undefined;
      }
      return transport(path, init);
    });

    await user.click(await button("Override locally www AAAA"));
    const dialog = await inDialog("Override www AAAA locally");
    expect(dialog.getByText(/inherited from the Default view/)).toBeDefined();
    await user.clear(dialog.getByLabelText("IPv6 address"));
    await paste(user, dialog.getByLabelText("IPv6 address"), "2001:db8:99::1");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));
    await user.click(await button("Save changes"));
    expect(await screen.findByText("1 change saved.")).toBeDefined();

    expect(sentBatchBody).toBeDefined();
    const parsed = JSON.parse(sentBatchBody ?? "{}") as { changes: { version: string | null }[] };
    expect(parsed.changes[0]?.version).toBeNull();

    // After saving, www AAAA in view internal is now a direct view override (editable/deletable).
    expect(await screen.findByRole("button", { name: "Edit www AAAA" })).toBeDefined();
    expect(await seriousViolations(container)).toEqual([]);
  });

  it("shows unlisted count on 409 group_in_use when zone_count > zones.length and requires strict name match", async () => {
    const { user, container } = await renderAs("admin", "/record-groups/std-site-01/settings");
    await screen.findByRole("heading", { level: 1, name: "std-site-01 Settings" });

    // Simulate 409 group_in_use where zone_count=150 but only 1 zone is returned in zones[].
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      if (init.method === "DELETE" && path === "/api/v1/record-groups/std-site-01") {
        return new Response(
          JSON.stringify({
            type: "about:blank",
            title: "Conflict",
            status: 409,
            code: "group_in_use",
            detail: "Record group is still attached to 150 zones or views.",
            zone_count: 150,
            zones: [{ zone: "shop.example.com", view: null }],
          }),
          { status: 409, headers: { "Content-Type": "application/problem+json" } },
        );
      }
      return transport(path, init);
    });

    await user.click(await button("Delete record group…"));
    const dialog = await inDialog("Delete record group");

    // Leading/trailing spaces must be rejected (strict equality without .trim()).
    await paste(user, dialog.getByLabelText("Type std-site-01 to confirm"), " std-site-01 ");
    await user.click(dialog.getByRole("button", { name: "Delete record group" }));
    expect(dialog.getByText(/Type .* exactly to continue\./)).toBeDefined();

    // Exact match triggers 409 group_in_use and shows unlisted count notice (149 of 150).
    await user.clear(dialog.getByLabelText("Type std-site-01 to confirm"));
    await paste(user, dialog.getByLabelText("Type std-site-01 to confirm"), "std-site-01");
    await user.click(dialog.getByRole("button", { name: "Delete record group" }));
    expect(
      await dialog.findByText(
        /149 of the 150 linked zones or views are not listed above \(outside your access scope or beyond the displayed limit\)\./,
      ),
    ).toBeDefined();
    expect(await seriousViolations(container)).toEqual([]);
  });

  it("shows LoadError in GroupZonesPage when GET /zones fails for an editor and uses server search in AttachZonesDialog", async () => {
    const { transport } = transportModule;
    const failSpy = vi
      .spyOn(transportModule, "transport")
      .mockImplementation(async (path, init) => {
        if ((init.method ?? "GET") === "GET" && path.startsWith("/api/v1/zones")) {
          return new Response(
            JSON.stringify({
              type: "about:blank",
              title: "Service Unavailable",
              status: 503,
              code: "service_unavailable",
              detail: "Zone list temporarily unavailable.",
            }),
            { status: 503, headers: { "Content-Type": "application/problem+json" } },
          );
        }
        return transport(path, init);
      });

    const first = await renderAs("editor", "/record-groups/std-site-01/zones");
    expect(await first.findByText(/Zone list temporarily unavailable\./)).toBeDefined();
    expect(first.getByRole("button", { name: "Try again" })).toBeDefined();
    failSpy.mockRestore();
    first.unmount();

    // Server-side search in AttachZonesDialog queries GET /zones?search=...
    const searchPaths: string[] = [];
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      if ((init.method ?? "GET") === "GET" && path.startsWith("/api/v1/zones")) {
        searchPaths.push(path);
      }
      return transport(path, init);
    });

    const { user } = await renderAs("admin", "/record-groups/mail-common/zones");
    await user.click(await button("Attach to zones"));
    const dialog = await inDialog("Attach record group to zones");
    await paste(user, dialog.getByLabelText("Filter zones"), "tenant-110");
    expect(await dialog.findByLabelText("tenant-110.example.net")).toBeDefined();
    expect(searchPaths.some((p) => p.includes("search=tenant-110"))).toBe(true);
  });

  it("disables Detach in SettingsPage while order is dirty and skips GET /record-groups for Viewers in ViewsPage", async () => {
    const { user, unmount } = await renderAs("admin", "/zones/shop.example.com/settings");
    await screen.findByRole("heading", { level: 1, name: "shop.example.com Settings" });
    expect(await screen.findByRole("link", { name: "std-site-01" })).toBeDefined();

    // Dirtying the record group order disables Detach… with an explanation.
    await user.selectOptions(await screen.findByLabelText("Add record group"), "mail-common");
    await user.click(await button("Add group"));
    const detachBtn = screen.getByRole("button", { name: "Detach std-site-01" });
    expect((detachBtn as HTMLButtonElement).disabled).toBe(true);
    expect(
      screen.getByText("Save or discard record group order changes before detaching."),
    ).toBeDefined();

    // Discarding order changes re-enables Detach….
    await user.click(await button("Discard order changes"));
    expect(
      screen.getByRole<HTMLButtonElement>("button", { name: "Detach std-site-01" }).disabled,
    ).toBe(false);
    unmount();

    // Viewer opening ViewsPage must NOT call GET /record-groups (canEdit is false).
    const { transport } = transportModule;
    const groupCalls: string[] = [];
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      if (path.startsWith("/api/v1/record-groups")) groupCalls.push(path);
      return transport(path, init);
    });
    await renderAs("viewer", "/zones/example.net/views");
    await screen.findByRole("table", { name: "Named views" });
    expect(groupCalls).toEqual([]);
  });

  it("blocks navigation with unsaved drafts in GroupRecordsPage and GroupSettingsPage (useBlocker)", async () => {
    // 1. GroupRecordsPage unsaved draft blocks navigation until confirmed.
    const rec = await renderAs("admin", "/record-groups/std-site-01");
    await screen.findByRole("table", { name: "Group record sets" });
    await rec.user.click(await button("Add record set"));
    const addDialog = await inDialog("New record set");
    await paste(rec.user, addDialog.getByLabelText("Name"), "blocked-nav");
    await paste(rec.user, addDialog.getByLabelText("IPv4 address"), "192.0.2.88");
    await paste(rec.user, addDialog.getByLabelText("Comment"), "draft metadata");
    await rec.user.click(
      addDialog.getByLabelText("Disable this record set (exclude from linked zones)"),
    );
    await rec.user.click(addDialog.getByRole("button", { name: "Add to pending changes" }));
    // Draft table shows metadata badges on the new unsaved row.
    expect(screen.getByText("Disabled")).toBeDefined();
    expect(screen.getByText(/draft metadata/)).toBeDefined();

    // Navigating away from the record group triggers useBlocker confirmation dialog.
    await rec.user.click(screen.getByRole("link", { name: "Record groups" }));
    const confirmRec = await inDialog("Discard what was not saved?");
    await rec.user.click(confirmRec.getByRole("button", { name: "Keep editing" }));
    expect(screen.getByText("1 pending change")).toBeDefined();
    rec.unmount();

    // 2. GroupSettingsPage dirty metadata blocks navigation until confirmed.
    const settings = await renderAs("admin", "/record-groups/std-site-01/settings");
    await screen.findByRole("heading", { level: 1, name: "std-site-01 Settings" });
    await paste(settings.user, await screen.findByLabelText("Description"), " unsaved edit");
    await settings.user.click(screen.getByRole("link", { name: "Records" }));
    const confirmSettings = await inDialog("Discard what was not saved?");
    await settings.user.click(confirmSettings.getByRole("button", { name: "Keep editing" }));
    expect(screen.getByRole("heading", { level: 1, name: "std-site-01 Settings" })).toBeDefined();
  });
});
