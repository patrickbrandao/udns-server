import { screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "../../api/client";
import type { ZoneKind } from "../../api/types";
import { seriousViolations } from "../../test/axe";
import { paste, renderAs } from "../../test/render";

function overrideZoneKind(kind: ZoneKind) {
  const origZone = api.zone.bind(api);
  return vi.spyOn(api, "zone").mockImplementation(async (name, signal) => {
    const z = await origZone(name, signal);
    return { ...z, kind };
  });
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("non-primary zone kinds (catalog, secondary, secondary_catalog)", () => {
  for (const kind of ["catalog", "secondary", "secondary_catalog"] as const) {
    it(`hides direct record, view, and history restore editing on ${kind} zones`, async () => {
      overrideZoneKind(kind);

      const { user, container } = await renderAs("admin", "/zones/example.net");
      await screen.findByRole("table", { name: "Record sets" });
      expect(await seriousViolations(container)).toEqual([]);

      // Records tab: read-only, no Add/Edit/Delete/Select controls.
      expect(screen.queryByRole("button", { name: "Add record set" })).toBeNull();
      expect(screen.queryByRole("button", { name: /^Edit / })).toBeNull();
      expect(screen.queryByRole("button", { name: /^Delete / })).toBeNull();
      expect(screen.queryByRole("checkbox", { name: /^Select / })).toBeNull();

      // Views tab: read-only, no New view button.
      await user.click(screen.getByRole("link", { name: "Views" }));
      await screen.findByText(/Named views are evaluated/);
      expect(screen.queryByRole("button", { name: "New view" })).toBeNull();

      // History tab: timeline stays readable, no Compare/Undo/Restore buttons.
      await user.click(screen.getByRole("link", { name: "History" }));
      const [firstShow] = await screen.findAllByRole("button", { name: /^Show \d/ });
      if (firstShow === undefined) throw new Error("expected history batch");
      expect(screen.queryByRole("button", { name: /Compare with now/ })).toBeNull();
      expect(screen.queryByRole("button", { name: /Undo this batch/ })).toBeNull();
      await user.click(firstShow);
      expect(screen.queryByRole("button", { name: /Restore/ })).toBeNull();
    });

    it(`hides local DNSSEC actions and routing/import settings while keeping TSIG keys and safe settings on ${kind} zones`, async () => {
      overrideZoneKind(kind);

      const { user, container } = await renderAs("admin", "/zones/shop.example.com/dnssec");
      await screen.findByText("Local DNSSEC signing does not apply to this zone");
      expect(await seriousViolations(container)).toEqual([]);
      if (kind === "catalog") {
        expect(
          screen.getByText("Catalog zones do not use local DNSSEC signing (RFC 9432)."),
        ).toBeDefined();
      } else {
        expect(
          screen.getByText(
            "Secondary zones serve transferred records verbatim and do not sign locally.",
          ),
        ).toBeDefined();
      }
      expect(screen.queryByRole("button", { name: "Turn DNSSEC on" })).toBeNull();

      // Settings tab: routing (alias_of/template/auto_ptr) and import are hidden;
      // status, query log, protocol options, export, clone, transfer action, and delete stay visible.
      await user.click(screen.getByRole("link", { name: "Settings" }));
      await screen.findByRole("heading", { name: /Zone status/ });
      expect(screen.queryByRole("heading", { name: "Routing, templates and Auto-PTR" })).toBeNull();
      expect(screen.queryByLabelText("Alias of zone")).toBeNull();
      expect(screen.queryByLabelText("Template zone")).toBeNull();
      expect(screen.queryByRole("button", { name: "Import records" })).toBeNull();
      expect(screen.queryByRole("button", { name: "Validate import (dry run)" })).toBeNull();
      expect(screen.getByRole("button", { name: "Disable zone" })).toBeDefined();
      expect(screen.getByRole("button", { name: "Export BIND zone file" })).toBeDefined();
      expect(screen.getByRole("button", { name: "Clone zone" })).toBeDefined();
      expect(screen.getByRole("button", { name: "Delete zone…" })).toBeDefined();
      if (kind === "catalog") {
        expect(screen.getByRole("button", { name: "Send NOTIFY" })).toBeDefined();
        expect(screen.queryByRole("button", { name: "Resync now" })).toBeNull();
      } else {
        expect(screen.getByRole("button", { name: "Resync now" })).toBeDefined();
        expect(screen.queryByRole("button", { name: "Send NOTIFY" })).toBeNull();
      }

      // TSIG keys tab remains visible and functional for DEC-P02 transfer keys!
      await user.click(screen.getByRole("link", { name: "TSIG keys" }));
      await user.click(await screen.findByRole("button", { name: "New key" }));
      const dialog = await screen.findByRole("dialog", { name: "New TSIG key" });
      await paste(user, screen.getByLabelText("Name"), `xfr-${kind.replace("_", "-")}`);
      await user.click(screen.getByLabelText("Only ACME challenges"));
      await user.click(screen.getByRole("button", { name: "Create key" }));
      await screen.findByRole("dialog", {
        name: new RegExp(`Key xfr-${kind.replace("_", "-")}\\.shop\\.example\\.com created`),
      });
      expect(dialog).toBeDefined();
    });
  }

  it("keeps TSIG keys tab accessible to zone editors on catalog zones (DEC-P02)", async () => {
    overrideZoneKind("catalog");
    const { user } = await renderAs("editor", "/zones/example.net");
    await screen.findByRole("table", { name: "Record sets" });
    expect(screen.queryByRole("button", { name: "Add record set" })).toBeNull();

    await user.click(screen.getByRole("link", { name: "TSIG keys" }));
    expect(await screen.findByRole("button", { name: "New key" })).toBeDefined();
  });

  it("allows only DNSSEC cleanup actions on legacy signed non-primary zones", async () => {
    // example.org is in awaiting_ds (allowed_actions includes confirm-ds, disable, set-denial):
    // on a legacy catalog zone, only disable ("Turn DNSSEC off") is offered and can be confirmed.
    overrideZoneKind("catalog");
    const { user, container } = await renderAs("admin", "/zones/example.org/dnssec");
    const disableBtn = await screen.findByRole("button", { name: "Turn DNSSEC off" });
    expect(await seriousViolations(container)).toEqual([]);
    expect(screen.queryByRole("button", { name: "Confirm the DS" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Change the proof of nonexistence" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Change the key" })).toBeNull();

    await user.click(disableBtn);
    const dialog = await screen.findByRole("dialog", { name: "Turn DNSSEC off" });
    expect(dialog).toBeDefined();
    await user.click(screen.getByRole("button", { name: "Start turning off" }));
    await screen.findByText("Now remove the DS at the registrar.");
    expect(
      await screen.findByRole("button", { name: "Confirm that the DS was removed" }),
    ).toBeDefined();
    expect(screen.getByRole("button", { name: "Keep DNSSEC on" })).toBeDefined();
  });

  it("exposes confirm-ds-removed and cancel cleanup actions on legacy disabling secondary zones", async () => {
    overrideZoneKind("secondary");
    await renderAs("admin", "/zones/old.example.org/dnssec");
    expect(
      await screen.findByRole("button", { name: "Confirm that the DS was removed" }),
    ).toBeDefined();
    expect(screen.getByRole("button", { name: "Keep DNSSEC on" })).toBeDefined();
    expect(screen.queryByRole("button", { name: "Turn DNSSEC on" })).toBeNull();
  });
});
