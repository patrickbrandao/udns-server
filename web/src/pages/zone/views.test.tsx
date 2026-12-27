import { act, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { api } from "../../api/client";
import * as transportModule from "../../api/transport";
import { simulatedPassword } from "../../mock/state";
import { seriousViolations } from "../../test/axe";
import { paste, renderAs } from "../../test/render";

const button = (name: string | RegExp) => screen.findByRole("button", { name });
const inDialog = async (name?: string) =>
  within(await screen.findByRole("dialog", name === undefined ? {} : { name }));

describe("views page", () => {
  it("lists named views ordered by priority and name, explains evaluation rules, and is read-only for viewers", async () => {
    await api.login("admin", simulatedPassword);
    await api.createView("example.net", {
      name: "zeta",
      priority: 5,
      networks: ["198.51.100.0/24"],
      countries: [],
    });
    await api.createView("example.net", {
      name: "alpha",
      priority: 10,
      networks: ["203.0.113.0/24"],
      countries: [],
    });

    const { container } = await renderAs("viewer", "/zones/example.net/views");
    expect(
      await screen.findByRole("heading", { level: 1, name: "example.net Views" }),
    ).toBeDefined();
    expect(
      await screen.findByText(/usually the recursive resolver, not the end user/i),
    ).toBeDefined();
    expect(await screen.findByText(/evaluated in ascending priority order/i)).toBeDefined();

    const table = await screen.findByRole("table", { name: "Named views" });
    const rows = within(table).getAllByRole("row").slice(1);
    const names = rows.map((tr) => within(tr).getByRole("rowheader").textContent.trim());
    expect(names).toEqual(["zeta", "alpha", "internal"]);

    // Link to Records with ?view= is available to viewers, while write controls are hidden.
    const internalLink = within(table).getByRole("link", { name: "Records in internal" });
    expect(internalLink.getAttribute("href")).toBe("/zones/example.net?view=internal");
    expect(screen.queryByRole("button", { name: /New view|Edit view|Delete view/ })).toBeNull();
    expect(await seriousViolations(container)).toEqual([]);
  });

  it("shows empty state when a zone has no named views", async () => {
    await renderAs("editor", "/zones/example.org/views");
    expect(
      await screen.findByText(
        "This zone has no named views. Every query is answered from the default view.",
      ),
    ).toBeDefined();
  });

  it("shows inactive badge and folds long network lists", async () => {
    const { transport } = transportModule;
    const networks = Array.from({ length: 8 }, (_, i) => `192.0.${String(i)}.0/24`);
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      if (path === "/api/v1/zones/example.net/views" && (init.method ?? "GET") === "GET") {
        return Response.json({
          items: [
            {
              name: "corp",
              priority: 5,
              networks,
              countries: ["BR", "US"],
              private: false,
              sets: 3,
              inactive: 2,
              version: "v99",
            },
          ],
        });
      }
      return transport(path, init);
    });

    const { user } = await renderAs("editor", "/zones/example.net/views");
    expect(await screen.findByText("3 sets")).toBeDefined();
    expect(screen.getByText("2 inactive")).toBeDefined();
    expect(screen.getByText("BR, US")).toBeDefined();
    expect(screen.queryByText("192.0.7.0/24")).toBeNull();

    await user.click(await button("Show all 8"));
    expect(screen.getByText("192.0.7.0/24")).toBeDefined();
  });

  it("validates fields, handles API 409/422 errors, creates, edits with 412 recovery, and deletes a view", async () => {
    const { user, container } = await renderAs("editor", "/zones/example.net/views");
    await screen.findByRole("table", { name: "Named views" });

    // Open New view dialog and check client-side validations.
    await user.click(await button("New view"));
    let dialog = await inDialog("New view");
    await user.click(dialog.getByRole("button", { name: "Create view" }));
    expect(dialog.getByText("Enter a view name.")).toBeDefined();
    expect(dialog.getByText("Enter at least one network or country.")).toBeDefined();

    await paste(user, dialog.getByLabelText("Name"), "default");
    await user.clear(dialog.getByLabelText("Priority"));
    await paste(user, dialog.getByLabelText("Priority"), "0");
    await paste(user, dialog.getByLabelText("Networks (CIDR)"), "not-a-cidr");
    await paste(user, dialog.getByLabelText("Countries (ISO alpha-2)"), "BRA");
    await user.click(dialog.getByRole("button", { name: "Create view" }));
    expect(dialog.getByText("The name default is reserved for the default view.")).toBeDefined();
    expect(dialog.getByText("Must be a whole number from 1 to 10000.")).toBeDefined();
    expect(dialog.getByText('"not-a-cidr" is not a valid IPv4 or IPv6 CIDR prefix.')).toBeDefined();
    expect(
      dialog.getByText('"BRA" is not a two-letter ISO 3166-1 alpha-2 country code.'),
    ).toBeDefined();

    // Invalid name format.
    await user.clear(dialog.getByLabelText("Name"));
    await paste(user, dialog.getByLabelText("Name"), "Bad_Name");
    await user.click(dialog.getByRole("button", { name: "Create view" }));
    expect(dialog.getByText(/Must start with a lowercase letter or digit/)).toBeDefined();

    // Duplicate name (409 name_in_use from API).
    await user.clear(dialog.getByLabelText("Name"));
    await paste(user, dialog.getByLabelText("Name"), "internal");
    await user.clear(dialog.getByLabelText("Priority"));
    await paste(user, dialog.getByLabelText("Priority"), "20");
    await user.clear(dialog.getByLabelText("Networks (CIDR)"));
    await paste(user, dialog.getByLabelText("Networks (CIDR)"), "198.51.100.0/24");
    await user.clear(dialog.getByLabelText("Countries (ISO alpha-2)"));
    await paste(user, dialog.getByLabelText("Countries (ISO alpha-2)"), "br");
    await user.click(dialog.getByRole("button", { name: "Create view" }));
    expect(await dialog.findByText("This zone already has a view with this name.")).toBeDefined();

    // Create a new view with network + country (lowercase normalized to uppercase).
    await user.clear(dialog.getByLabelText("Name"));
    await paste(user, dialog.getByLabelText("Name"), "brazil");
    await user.click(dialog.getByRole("button", { name: "Create view" }));
    expect(await screen.findByText(/View brazil created\./)).toBeDefined();

    // GeoIP warning appears on the Views page because a country view exists and GeoIP is not loaded.
    expect(await screen.findByText("GeoIP database unavailable")).toBeDefined();
    expect(screen.getByText(/No GeoIP database is configured on this server/)).toBeDefined();
    expect(screen.getByText("BR")).toBeDefined();
    expect(await seriousViolations(container)).toEqual([]);

    // Edit view with 412 version_conflict recovery.
    await user.click(await button("Edit view brazil"));
    dialog = await inDialog("Edit view brazil");
    await user.clear(dialog.getByLabelText("Priority"));
    await paste(user, dialog.getByLabelText("Priority"), "5");

    // Simulate concurrent edit by someone else before submitting.
    const current = await api.getView("example.net", "brazil", new AbortController().signal);
    await api.updateView("example.net", current, {
      priority: 15,
      networks: ["198.51.100.0/24"],
      countries: ["BR", "AR"],
    });

    await user.click(dialog.getByRole("button", { name: "Save view" }));
    expect(await dialog.findByText("Could not save the view")).toBeDefined();
    expect(dialog.getByText("Current priority")).toBeDefined();
    expect(dialog.getByText("AR, BR")).toBeDefined();
    // Typed value is preserved.
    expect(dialog.getByLabelText<HTMLInputElement>("Priority").value).toBe("5");

    // Read what is there now updates version and untouched fields while keeping touched priority.
    expect(dialog.getByText("Current private")).toBeDefined();
    await user.click(dialog.getByRole("button", { name: "Read what is there now" }));
    expect(dialog.getByLabelText<HTMLInputElement>("Priority").value).toBe("5");
    expect(dialog.getByLabelText<HTMLInputElement>("Countries (ISO alpha-2)").value).toBe("AR, BR");
    expect(dialog.getByText(/Current value on the server:/)).toBeDefined();
    await user.click(dialog.getByRole("button", { name: "Save view" }));
    expect(await screen.findByText(/View brazil saved\./)).toBeDefined();
    const afterFirstConflict = await api.getView(
      "example.net",
      "brazil",
      new AbortController().signal,
    );
    expect(afterFirstConflict.priority).toBe(5);
    expect(afterFirstConflict.countries).toEqual(["AR", "BR"]);

    // 412 without `current` (conflict === undefined) resyncs base and untouched fields after onReload
    // so save succeeds without clobbering concurrent changes to countries/private,
    // and 422 field error on `private` renders inline on the checkbox.
    await user.click(await button("Edit view brazil"));
    dialog = await inDialog("Edit view brazil");
    await user.clear(dialog.getByLabelText("Priority"));
    await paste(user, dialog.getByLabelText("Priority"), "7");
    const cur2 = await api.getView("example.net", "brazil", new AbortController().signal);
    await api.updateView("example.net", cur2, {
      priority: 25,
      networks: ["198.51.100.0/24"],
      countries: ["BR", "CL"],
      private: true,
    });
    const { transport } = transportModule;
    let stripCurrentOnce = true;
    let failPrivateOnce = true;
    const spy = vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      if (init.method === "PUT" && !stripCurrentOnce && failPrivateOnce) {
        failPrivateOnce = false;
        return Response.json(
          {
            type: "about:blank",
            title: "Unprocessable Entity",
            status: 422,
            code: "invalid_request",
            detail: "Private setting refused.",
            errors: [
              {
                index: null,
                field: "private",
                name: null,
                type: null,
                detail: "Private flag not allowed here.",
              },
            ],
          },
          { status: 422, headers: { "Content-Type": "application/problem+json" } },
        );
      }
      const response = await transport(path, init);
      if (init.method === "PUT" && response.status === 412 && stripCurrentOnce) {
        stripCurrentOnce = false;
        const body = (await response.json()) as Record<string, unknown>;
        return Response.json({ ...body, current: undefined }, { status: 412 });
      }
      return response;
    });
    await user.click(dialog.getByRole("button", { name: "Save view" }));
    await dialog.findByText("Could not save the view");
    await user.click(dialog.getByRole("button", { name: "Read what is there now" }));
    await waitFor(() => {
      expect(dialog.queryByText("Could not save the view")).toBeNull();
      expect(dialog.getByLabelText<HTMLInputElement>("Countries (ISO alpha-2)").value).toBe(
        "BR, CL",
      );
      expect(
        dialog.getByLabelText<HTMLInputElement>("Private view (ignore EDNS Client Subnet)").checked,
      ).toBe(true);
    });
    expect(dialog.getByLabelText<HTMLInputElement>("Priority").value).toBe("7");
    await user.click(dialog.getByRole("button", { name: "Save view" }));
    expect(await dialog.findByText("Private flag not allowed here.")).toBeDefined();
    spy.mockRestore();
    await user.click(dialog.getByRole("button", { name: "Save view" }));
    expect(await screen.findByText(/View brazil saved\./)).toBeDefined();
    const afterSecondConflict = await api.getView(
      "example.net",
      "brazil",
      new AbortController().signal,
    );
    expect(afterSecondConflict.priority).toBe(7);
    expect(afterSecondConflict.countries).toEqual(["BR", "CL"]);
    expect(afterSecondConflict.private).toBe(true);

    // Delete view via ConfirmDialog.
    await user.click(await button("Delete view brazil"));
    dialog = await inDialog("Delete view");
    expect(dialog.getByText(/The default view is not affected\./)).toBeDefined();
    await user.click(dialog.getByRole("button", { name: "Delete view" }));
    expect(await screen.findByText(/View brazil deleted\./)).toBeDefined();
    await waitFor(() => {
      expect(screen.queryByRole("button", { name: "Delete view brazil" })).toBeNull();
    });
    // GeoIP warning disappears once the last country view is deleted.
    expect(screen.queryByText("GeoIP database unavailable")).toBeNull();
  });

  it("shows configured-but-not-loaded GeoIP warning, and hides warning when GeoIP is loaded", async () => {
    await api.login("admin", simulatedPassword);
    await api.createView("example.net", {
      name: "eu",
      priority: 20,
      networks: [],
      countries: ["DE"],
    });

    const { transport } = transportModule;
    let geoip = { configured: true, loaded: false, updated_at: null as string | null };
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      const response = await transport(path, init);
      if (path === "/api/v1/status") {
        const body = (await response.json()) as Record<string, unknown>;
        return Response.json({
          ...body,
          geoip,
          warnings: geoip.loaded
            ? []
            : [{ code: "geoip_unavailable", detail: "GeoIP file failed to load." }],
        });
      }
      return response;
    });

    const first = await renderAs("admin", "/zones/example.net/views");
    expect(await screen.findByText("GeoIP database unavailable")).toBeDefined();
    expect(
      screen.getByText(/The configured GeoIP database is not loaded on this server/),
    ).toBeDefined();
    first.unmount();

    geoip = { configured: true, loaded: true, updated_at: "2026-12-13T10:00:00Z" };
    await renderAs("admin", "/zones/example.net/views");
    await screen.findByRole("table", { name: "Named views" });
    expect(screen.queryByText("GeoIP database unavailable")).toBeNull();
  });

  it("surfaces 409 limit_reached and 422 API findings on view creation", async () => {
    const { transport } = transportModule;
    let mode: "limit" | "findings" = "limit";
    vi.spyOn(transportModule, "transport").mockImplementation((path, init) => {
      if (path === "/api/v1/zones/example.net/views" && init.method === "POST") {
        if (mode === "limit") {
          return Promise.resolve(
            Response.json(
              {
                type: "about:blank",
                title: "Conflict",
                status: 409,
                code: "limit_reached",
                detail: "A zone can have at most 32 named views.",
                errors: [
                  {
                    index: null,
                    field: null,
                    name: null,
                    type: null,
                    detail: "A zone can have at most 32 named views.",
                  },
                ],
              },
              { status: 409, headers: { "Content-Type": "application/problem+json" } },
            ),
          );
        }
        return Promise.resolve(
          Response.json(
            {
              type: "about:blank",
              title: "Unprocessable Entity",
              status: 422,
              code: "invalid_request",
              detail: "Invalid country.",
              errors: [
                {
                  index: 0,
                  field: "countries",
                  name: null,
                  type: null,
                  detail: "Country code rejected by server.",
                },
              ],
            },
            { status: 422, headers: { "Content-Type": "application/problem+json" } },
          ),
        );
      }
      return transport(path, init);
    });

    const { user } = await renderAs("editor", "/zones/example.net/views");
    await user.click(await button("New view"));
    const dialog = await inDialog("New view");
    await paste(user, dialog.getByLabelText("Name"), "extra");
    await paste(user, dialog.getByLabelText("Countries (ISO alpha-2)"), "BR");
    await user.click(dialog.getByRole("button", { name: "Create view" }));
    expect(await dialog.findByText("A zone can have at most 32 named views.")).toBeDefined();

    mode = "findings";
    await user.click(dialog.getByRole("button", { name: "Create view" }));
    expect(await dialog.findByText("Country code rejected by server.")).toBeDefined();
  });

  it("asks before discarding unsaved edits when closing New view dialog", async () => {
    const { user } = await renderAs("editor", "/zones/example.net/views");
    await user.click(await button("New view"));
    const dialog = await inDialog("New view");
    await paste(user, dialog.getByLabelText("Name"), "draftview");
    await user.click(dialog.getByRole("button", { name: "Cancel" }));
    const confirm = await inDialog("Discard what was not saved?");
    expect(confirm.getByText("The new view")).toBeDefined();
    await user.click(confirm.getByRole("button", { name: "Discard" }));
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).toBeNull();
    });
  });

  it("orders equal-priority views by ASCII name identical to Go (a0 before a_1)", async () => {
    await api.login("admin", simulatedPassword);
    await api.createView("example.net", {
      name: "a_1",
      priority: 10,
      networks: ["198.51.100.0/24"],
      countries: [],
    });
    await api.createView("example.net", {
      name: "a0",
      priority: 10,
      networks: ["203.0.113.0/24"],
      countries: [],
    });

    const viewsRender = await renderAs("viewer", "/zones/example.net/views");
    const table = await screen.findByRole("table", { name: "Named views" });
    const names = within(table)
      .getAllByRole("row")
      .slice(1)
      .map((tr) => within(tr).getByRole("rowheader").textContent.trim());
    expect(names).toEqual(["a0", "a_1", "internal"]);
    viewsRender.unmount();

    await renderAs("viewer", "/zones/example.net");
    const selector = await screen.findByLabelText<HTMLSelectElement>("View");
    const optionValues = within(selector)
      .getAllByRole("option")
      .map((o) => o.getAttribute("value"));
    expect(optionValues).toEqual(["", "a0", "a_1", "internal"]);
  });

  it("warns and discards pending drafts when deleting the view they belong to", async () => {
    const { user, router } = await renderAs("editor", "/zones/example.net?view=internal");
    await screen.findByText("192.0.2.99");

    // Create a pending change in internal view.
    await user.click(await button("Add record set"));
    const form = await inDialog("New record set");
    await paste(user, form.getByLabelText("Name"), "temp");
    await paste(user, form.getByLabelText("IPv4 address"), "192.0.2.210");
    await user.click(form.getByRole("button", { name: "Add to pending changes" }));
    await screen.findByText("1 pending change");

    // Switch to Views tab and delete the view that holds the pending draft.
    await user.click(screen.getByRole("link", { name: "Views" }));
    await screen.findByRole("table", { name: "Named views" });
    expect(screen.getByRole("link", { name: "Records (1 pending)" })).toBeDefined();

    await user.click(await button("Delete view internal"));
    const confirm = await inDialog("Delete view");
    expect(
      confirm.getByText("Your pending unsaved changes in this view will also be discarded."),
    ).toBeDefined();
    await user.click(confirm.getByRole("button", { name: "Delete view" }));
    expect(await screen.findByText(/View internal deleted\./)).toBeDefined();

    // Pending badge is gone and clicking Records opens Default cleanly with no discard prompt.
    const recordsTab = await screen.findByRole("link", { name: "Records" });
    expect(recordsTab.getAttribute("href")).toBe("/zones/example.net");
    await user.click(recordsTab);
    expect(router.state.location.search).toBe("");
    await screen.findByText("status.example.org.");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.queryByText("192.0.2.210")).toBeNull();
  });

  it("clears the mutual networks/countries error when typing either field, without hiding format errors", async () => {
    const { user } = await renderAs("editor", "/zones/example.net/views");
    await screen.findByRole("table", { name: "Named views" });
    await user.click(await button("New view"));
    const dialog = await inDialog("New view");

    await paste(user, dialog.getByLabelText("Name"), "geo");
    await user.click(dialog.getByRole("button", { name: "Create view" }));
    expect(dialog.getByText("Enter at least one network or country.")).toBeDefined();

    // Editing countries clears the mutual error on networks.
    await paste(user, dialog.getByLabelText("Countries (ISO alpha-2)"), "BR");
    expect(dialog.queryByText("Enter at least one network or country.")).toBeNull();

    // Clearing countries and submitting brings it back; editing networks also clears it.
    await user.clear(dialog.getByLabelText("Countries (ISO alpha-2)"));
    await user.click(dialog.getByRole("button", { name: "Create view" }));
    expect(dialog.getByText("Enter at least one network or country.")).toBeDefined();
    await paste(user, dialog.getByLabelText("Networks (CIDR)"), "198.51.100.0/24");
    expect(dialog.queryByText("Enter at least one network or country.")).toBeNull();

    // Editing countries must NOT clear a real CIDR format error in networks.
    await user.clear(dialog.getByLabelText("Networks (CIDR)"));
    await paste(user, dialog.getByLabelText("Networks (CIDR)"), "bad-cidr");
    await user.click(dialog.getByRole("button", { name: "Create view" }));
    expect(dialog.getByText('"bad-cidr" is not a valid IPv4 or IPv6 CIDR prefix.')).toBeDefined();
    await paste(user, dialog.getByLabelText("Countries (ISO alpha-2)"), "US");
    expect(dialog.getByText('"bad-cidr" is not a valid IPv4 or IPv6 CIDR prefix.')).toBeDefined();
  });
});

describe("records view selector", () => {
  it("hides the view selector when a zone has no named views", async () => {
    await renderAs("editor", "/zones/example.org");
    await screen.findByRole("table", { name: "Record sets" });
    expect(screen.queryByLabelText("View")).toBeNull();
  });

  it("switches views, guards unsaved changes, hides SOA, and saves view overrides with ?view=", async () => {
    const { user, router, container } = await renderAs("editor", "/zones/example.net");
    const selector = await screen.findByLabelText<HTMLSelectElement>("View");
    expect(selector.value).toBe("");

    // Make a pending change in Default, then try switching to internal -> unsaved guard asks.
    await user.click(await button("Delete status CNAME"));
    await screen.findByText("1 pending change");
    await user.selectOptions(selector, "internal");
    let discard = await inDialog("Discard what was not saved?");
    expect(discard.getByText("1 change to example.net")).toBeDefined();
    // Keep editing cancels the switch.
    await user.click(discard.getByRole("button", { name: "Keep editing" }));
    expect(screen.getByLabelText<HTMLSelectElement>("View").value).toBe("");
    expect(screen.getByText("1 pending change")).toBeDefined();

    // Switching again and discarding opens the internal view.
    await user.selectOptions(screen.getByLabelText("View"), "internal");
    discard = await inDialog("Discard what was not saved?");
    await user.click(discard.getByRole("button", { name: "Discard" }));
    expect(router.state.location.search).toBe("?view=internal");
    expect(await screen.findByText(/This view stores only overridden record sets/)).toBeDefined();
    expect(await screen.findByText("192.0.2.99")).toBeDefined();
    expect(screen.queryByText("status.example.org.")).toBeNull();

    // SOA is omitted from Type filter and New record set type list inside a named view.
    const filterTypes = within(screen.getByLabelText("Type"))
      .getAllByRole("option")
      .map((o) => o.textContent);
    expect(filterTypes).not.toContain("SOA");

    await user.click(await button("Add record set"));
    const dialog = await inDialog("New record set");
    expect(dialog.getByText(/In view/)).toBeDefined();
    const dialogTypes = within(dialog.getByLabelText("Type"))
      .getAllByRole("option")
      .map((o) => o.getAttribute("value"));
    expect(dialogTypes).not.toContain("SOA");
    await paste(user, dialog.getByLabelText("Name"), "api");
    await paste(user, dialog.getByLabelText("IPv4 address"), "192.0.2.150");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));

    // Pending changes survive moving to Views tab and back via Records tab.
    await user.click(screen.getByRole("link", { name: "Views" }));
    await screen.findByRole("heading", { level: 1, name: "example.net Views" });
    await user.click(screen.getByRole("link", { name: /Records \(1 pending\)/ }));
    expect(router.state.location.search).toBe("?view=internal");
    expect(await screen.findByText("1 pending change")).toBeDefined();

    // Review runs dry_run against ?view=internal and saving persists to the view.
    await user.click(await button("Review"));
    const review = await inDialog("Review pending changes");
    expect(review.getByText(/View:/)).toBeDefined();
    await review.findByText("All of them are saved together, or none is.");
    await user.click(review.getByRole("button", { name: "Save 1 change" }));
    expect(await screen.findByText("1 change saved.")).toBeDefined();
    expect(await screen.findByText("192.0.2.150")).toBeDefined();
    expect(await seriousViolations(container)).toEqual([]);

    // Default view was not modified by the view override.
    await user.selectOptions(await screen.findByLabelText("View"), "");
    await screen.findByText("status.example.org.");
    expect(screen.queryByText("192.0.2.150")).toBeNull();
  });

  it("shows a helpful empty state for a view with no overrides and guards navigation from Views tab", async () => {
    await api.login("admin", simulatedPassword);
    await api.createView("example.net", {
      name: "emptyview",
      priority: 30,
      networks: ["203.0.113.0/24"],
      countries: [],
    });

    const { user, router } = await renderAs("editor", "/zones/example.net?view=emptyview");
    expect(
      await screen.findByText(
        "No overridden record sets in this view. All queries matching this view inherit records from the Default view.",
      ),
    ).toBeDefined();

    // Add a pending change in emptyview, go to Views tab, click Records of internal -> unsaved guard.
    await user.click(await button("Add record set"));
    const dialog = await inDialog("New record set");
    await paste(user, dialog.getByLabelText("Name"), "app");
    await paste(user, dialog.getByLabelText("IPv4 address"), "203.0.113.5");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));

    await user.click(screen.getByRole("link", { name: "Views" }));
    await screen.findByRole("table", { name: "Named views" });
    await user.click(screen.getByRole("link", { name: "Records in internal" }));
    const discard = await inDialog("Discard what was not saved?");
    expect(discard.getByText("1 change to example.net (view emptyview)")).toBeDefined();
    await user.click(discard.getByRole("button", { name: "Discard" }));
    expect(router.state.location.search).toBe("?view=internal");
    expect(await screen.findByText("192.0.2.99")).toBeDefined();
  });

  it("handles a nonexistent ?view= gracefully with actions to return to Default or manage views", async () => {
    const { user, router } = await renderAs("editor", "/zones/example.net?view=does-not-exist");
    expect(await screen.findByText("View not found")).toBeDefined();
    expect(screen.getByText(/There is no named view/)).toBeDefined();
    expect(screen.queryByRole("button", { name: "Add record set" })).toBeNull();
    expect(screen.getByRole("link", { name: "Manage views" }).getAttribute("href")).toBe(
      "/zones/example.net/views",
    );

    await user.click(await button("Switch to Default view"));
    expect(router.state.location.search).toBe("");
    await screen.findByRole("table", { name: "Record sets" });
  });

  it("blocks browser history Back across ?view= changes and never leaks drafts into Default", async () => {
    const { user, router } = await renderAs("editor", "/zones/example.net");
    await screen.findByText("status.example.org.");

    // Build history: /zones/example.net -> /zones/example.net/views -> /zones/example.net?view=internal
    await user.click(screen.getByRole("link", { name: "Views" }));
    await screen.findByRole("table", { name: "Named views" });
    await user.click(screen.getByRole("link", { name: "Records in internal" }));
    await screen.findByText("192.0.2.99");
    expect(router.state.location.search).toBe("?view=internal");

    // Create pending draft `leaked A 192.0.2.250` in internal view.
    await user.click(await button("Add record set"));
    const form = await inDialog("New record set");
    await paste(user, form.getByLabelText("Name"), "leaked");
    await paste(user, form.getByLabelText("IPv4 address"), "192.0.2.250");
    await user.click(form.getByRole("button", { name: "Add to pending changes" }));
    expect(await screen.findByText("192.0.2.250")).toBeDefined();
    expect(screen.getByText("1 pending change")).toBeDefined();

    // Navigate back 2 history entries directly to /zones/example.net (Default).
    await act(async () => {
      await router.navigate(-2);
    });
    let confirm = await inDialog("Discard what was not saved?");
    expect(confirm.getByText("1 change to example.net (view internal)")).toBeDefined();

    // Keep editing stays in internal with the draft intact.
    await user.click(confirm.getByRole("button", { name: "Keep editing" }));
    expect(router.state.location.search).toBe("?view=internal");
    expect(screen.getByText("1 pending change")).toBeDefined();
    expect(screen.getByText("192.0.2.250")).toBeDefined();

    // Going back again and confirming Discard clears drafts and lands cleanly on Default.
    await act(async () => {
      await router.navigate(-2);
    });
    confirm = await inDialog("Discard what was not saved?");
    await user.click(confirm.getByRole("button", { name: "Discard" }));
    await waitFor(() => {
      expect(router.state.location.pathname).toBe("/zones/example.net");
      expect(router.state.location.search).toBe("");
    });
    await screen.findByText("status.example.org.");
    expect(screen.queryByText("192.0.2.250")).toBeNull();
    expect(screen.queryByText("leaked")).toBeNull();
    expect(screen.queryByText(/pending change/)).toBeNull();

    // Backend Default view has no leaked record.
    const defaultSets = await api.rrsets(
      "example.net",
      { search: "leaked", type: "", inactive: false },
      null,
      new AbortController().signal,
    );
    expect(defaultSets.items).toEqual([]);
  });

  it("guards the stale ACME challenge Show it link when pending drafts exist in a named view", async () => {
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      const response = await transport(path, init);
      if (path === "/api/v1/zones/example.net" && (init.method ?? "GET") === "GET") {
        const body = (await response.json()) as Record<string, unknown>;
        return Response.json({
          ...body,
          stale_challenges: ["_acme-challenge"],
        });
      }
      return response;
    });

    const { user, router } = await renderAs("editor", "/zones/example.net?view=internal");
    await screen.findByText("192.0.2.99");
    expect(screen.getByText("ACME challenges left behind")).toBeDefined();

    await user.click(await button("Add record set"));
    const form = await inDialog("New record set");
    await paste(user, form.getByLabelText("Name"), "leaked");
    await paste(user, form.getByLabelText("IPv4 address"), "192.0.2.250");
    await user.click(form.getByRole("button", { name: "Add to pending changes" }));
    await screen.findByText("1 pending change");

    // Clicking "Show it" targets Default (?name=_acme-challenge&type=TXT), so unsaved guard asks.
    await user.click(screen.getByRole("link", { name: "Show it" }));
    let confirm = await inDialog("Discard what was not saved?");
    expect(confirm.getByText("1 change to example.net (view internal)")).toBeDefined();
    await user.click(confirm.getByRole("button", { name: "Keep editing" }));
    expect(router.state.location.search).toBe("?view=internal");
    expect(screen.getByText("192.0.2.250")).toBeDefined();

    await user.click(screen.getByRole("link", { name: "Show it" }));
    confirm = await inDialog("Discard what was not saved?");
    await user.click(confirm.getByRole("button", { name: "Discard" }));
    await waitFor(() => {
      expect(router.state.location.search).toBe("?name=_acme-challenge&type=TXT");
    });
    expect(screen.queryByText("192.0.2.250")).toBeNull();
    expect(screen.queryByText(/pending change/)).toBeNull();
  });

  it("disables view switching while saving and ignores late saveBatch resolution after discarding into another view", async () => {
    const { transport } = transportModule;
    let resolveSave: ((res: Response) => void) | undefined;
    let rejectSave: ((err: Error) => void) | undefined;

    vi.spyOn(transportModule, "transport").mockImplementation((path, init) => {
      if (path === "/api/v1/zones/example.net/batches?view=internal" && init.method === "POST") {
        return new Promise<Response>((resolve, reject) => {
          resolveSave = resolve;
          rejectSave = reject;
        });
      }
      return transport(path, init);
    });

    const { user, router } = await renderAs("editor", "/zones/example.net");
    await screen.findByText("status.example.org.");
    await user.click(screen.getByRole("link", { name: "Views" }));
    await screen.findByRole("table", { name: "Named views" });
    await user.click(screen.getByRole("link", { name: "Records in internal" }));
    await screen.findByText("192.0.2.99");

    // Queue a pending draft and start saving it in `internal`.
    await user.click(await button("Add record set"));
    let form = await inDialog("New record set");
    await paste(user, form.getByLabelText("Name"), "inflight");
    await paste(user, form.getByLabelText("IPv4 address"), "192.0.2.200");
    await user.click(form.getByRole("button", { name: "Add to pending changes" }));
    await user.click(await button("Save changes"));

    // View selector is disabled while saveBatch is in flight.
    await waitFor(() => {
      expect(screen.getByLabelText<HTMLSelectElement>("View").disabled).toBe(true);
      expect(resolveSave).toBeDefined();
    });

    // Navigating back to Default triggers the unsaved guard; discarding switches cleanly.
    await act(async () => {
      await router.navigate(-2);
    });
    let confirm = await inDialog("Discard what was not saved?");
    await user.click(confirm.getByRole("button", { name: "Discard" }));
    await waitFor(() => {
      expect(router.state.location.search).toBe("");
    });
    await screen.findByText("status.example.org.");
    expect((await screen.findByLabelText<HTMLSelectElement>("View")).disabled).toBe(false);

    // Late successful response from internal's saveBatch must NOT contaminate Default.
    await act(async () => {
      resolveSave?.(
        Response.json({
          batch: "v999",
          content_version: "c999",
          changes: [
            {
              name: "inflight",
              type: "A",
              before: null,
              after: { ttl: 3600, records: ["192.0.2.200"] },
            },
          ],
          problems: [],
          warnings: [],
        }),
      );
      await Promise.resolve();
    });
    expect(screen.queryByText("1 change saved.")).toBeNull();
    expect(screen.queryByText("192.0.2.200")).toBeNull();
    expect(screen.queryByRole("dialog")).toBeNull();

    // Also verify late rejection from an earlier view never opens ReviewDialog on the new view.
    resolveSave = undefined;
    rejectSave = undefined;
    await user.click(screen.getByRole("link", { name: "Views" }));
    await screen.findByRole("table", { name: "Named views" });
    await user.click(screen.getByRole("link", { name: "Records in internal" }));
    await screen.findByText("192.0.2.99");
    await user.click(await button("Add record set"));
    form = await inDialog("New record set");
    await paste(user, form.getByLabelText("Name"), "inflight2");
    await paste(user, form.getByLabelText("IPv4 address"), "192.0.2.201");
    await user.click(form.getByRole("button", { name: "Add to pending changes" }));
    await user.click(await button("Save changes"));
    await waitFor(() => {
      expect(rejectSave).toBeDefined();
    });

    await act(async () => {
      await router.navigate(-2);
    });
    confirm = await inDialog("Discard what was not saved?");
    await user.click(confirm.getByRole("button", { name: "Discard" }));
    await waitFor(() => {
      expect(router.state.location.search).toBe("");
    });
    await screen.findByText("status.example.org.");

    await act(async () => {
      rejectSave?.(new Error("late network failure"));
      await Promise.resolve();
    });
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.queryByText("Nothing was saved")).toBeNull();
    expect(screen.queryByText("192.0.2.201")).toBeNull();
  });
});
