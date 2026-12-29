import { screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { api } from "../../api/client";
import * as transportModule from "../../api/transport";
import { simulatedPassword } from "../../mock/state";
import { seriousViolations } from "../../test/axe";
import { paste, renderAs } from "../../test/render";
import { plain } from "../../untrusted";

const button = (name: string | RegExp) => screen.findByRole("button", { name });
const inDialog = async (name: string) => within(await screen.findByRole("dialog", { name }));

describe("transfers page", () => {
  it("enforces RBAC on primary zone transfers: viewer & plain editor read-only, manage_transfers & admin full edit", async () => {
    // Viewer sees status + read-only summary, no NOTIFY or config form.
    const viewer = await renderAs("viewer", "/zones/example.net/transfers");
    expect(
      await screen.findByRole("heading", { level: 1, name: "example.net Transfers" }),
    ).toBeDefined();
    expect(await screen.findByText("Primary")).toBeDefined();
    expect(screen.queryByRole("button", { name: "Send NOTIFY" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Save transfer configuration" })).toBeNull();
    expect(await seriousViolations(viewer.container)).toEqual([]);
    viewer.unmount();

    // Under F19 (specs/022), plain editor does not have manage_transfers by default -> read-only.
    const plainEditor = await renderAs("editor", "/zones/example.net/transfers");
    expect(await screen.findByText("Primary")).toBeDefined();
    expect(screen.queryByRole("button", { name: "Send NOTIFY" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Save transfer configuration" })).toBeNull();
    plainEditor.unmount();

    // Grant manage_transfers to editor -> can send NOTIFY and edit transfer configuration.
    await api.login("admin", simulatedPassword);
    const curPerm = await api.getPermission("editor", "example.net", new AbortController().signal);
    await api.setPermission(
      "editor",
      "example.net",
      {
        role: "editor",
        capabilities: {
          manage_dnssec: false,
          manage_views: false,
          manage_transfers: true,
          manage_tsig: true,
          manage_groups_binding: true,
          manage_generate: false,
          manage_options: false,
        },
      },
      curPerm,
    );
    const grantedEditor = await renderAs("editor", "/zones/example.net/transfers");
    await grantedEditor.user.click(await button("Send NOTIFY"));
    expect(await screen.findByText("NOTIFY sent to 0 target(s).")).toBeDefined();
    expect(screen.getByRole("button", { name: "Save transfer configuration" })).toBeDefined();
    grantedEditor.unmount();
  });

  it("edits primary transfer rules and NOTIFY targets, handles 412 conflict, and guards unsaved edits", async () => {
    const { user, container } = await renderAs("admin", "/zones/example.net/transfers");
    await screen.findByText("Primary");

    // Empty allow_transfer rule (no CIDR and no TSIG key) is rejected inline,
    // and useUnsaved still guards leaving even with partial/empty rows (D-08, D-11).
    await user.click(await button("Add transfer rule"));
    await user.click(await button("Save transfer configuration"));
    expect(screen.getByText("Enter at least one CIDR or TSIG key.")).toBeDefined();
    await user.click(screen.getByRole("link", { name: "Zones" }));
    let discard = await inDialog("Discard what was not saved?");
    expect(discard.getByText("Transfer configuration for example.net")).toBeDefined();
    await user.click(discard.getByRole("button", { name: "Keep editing" }));

    // Add an invalid CIDR rule -> rejected locally.
    await paste(user, screen.getByLabelText("Transfer rule 1 CIDRs"), "not-a-cidr");
    await user.click(await button("Save transfer configuration"));
    expect(screen.getByText('"not-a-cidr" is not a valid CIDR prefix.')).toBeDefined();

    // Fix CIDR, add NOTIFY target, toggle notify_zone_ns -> verify unsaved guard works before saving.
    await user.clear(screen.getByLabelText("Transfer rule 1 CIDRs"));
    await paste(user, screen.getByLabelText("Transfer rule 1 CIDRs"), "198.51.100.0/24");
    await user.click(await button("Add NOTIFY target"));
    await paste(user, screen.getByLabelText("NOTIFY target 1 address"), "198.51.100.10");
    await paste(user, screen.getByLabelText("NOTIFY target 1 port"), "53");
    await user.click(screen.getByLabelText("Notify zone NS records"));

    await user.click(screen.getByRole("link", { name: "Zones" }));
    discard = await inDialog("Discard what was not saved?");
    expect(discard.getByText("Transfer configuration for example.net")).toBeDefined();
    await user.click(discard.getByRole("button", { name: "Keep editing" }));

    // Simulate concurrent edit -> 412 conflict showing current vs submitted summary.
    const cur = await api.zone("example.net", new AbortController().signal);
    await api.setZoneTransfer(cur, {
      transfer: { notify_zone_ns: true },
    });
    await user.click(await button("Save transfer configuration"));
    expect(await screen.findByText("Could not save transfer configuration")).toBeDefined();
    expect(screen.getByText("Current configuration")).toBeDefined();
    expect(screen.getByText("Submitted configuration")).toBeDefined();

    // Read what is there now updates version while preserving the typed draft and showing server state (D-04).
    await user.click(await button("Read what is there now"));
    await waitFor(() => {
      expect(screen.queryByText("Could not save transfer configuration")).toBeNull();
    });
    expect(screen.getByText("Current transfer configuration read from the server")).toBeDefined();
    expect(screen.getByText(/Current configuration on the server: notify NS/)).toBeDefined();
    expect(screen.getByLabelText<HTMLTextAreaElement>("Transfer rule 1 CIDRs").value).toBe(
      "198.51.100.0/24",
    );
    expect(screen.getByLabelText<HTMLInputElement>("NOTIFY target 1 address").value).toBe(
      "198.51.100.10",
    );
    // Saving directly succeeds with the preserved draft without retyping.
    await user.click(await button("Save transfer configuration"));
    expect(await screen.findByText("Transfer configuration saved.")).toBeDefined();

    await user.click(await button("Send NOTIFY"));
    expect(await screen.findByText("NOTIFY sent to 1 target(s).")).toBeDefined();
    expect(await seriousViolations(container)).toEqual([]);
  });

  it("configures secondary primaries, UPDATE forwarding, F16 SOA timer bounds, and triggers Resync", async () => {
    await api.login("admin", simulatedPassword);
    await api.createZones({
      names: ["sec-test.example"],
      kind: "secondary",
      transfer: {
        primaries: [{ address: "192.0.2.10", port: 53, transport: "tcp" }],
        zonemd_validation: "disabled",
      },
    });

    const { user, container } = await renderAs("admin", "/zones/sec-test.example/transfers");
    expect(await screen.findByText("Secondary")).toBeDefined();
    expect(screen.getByText("pending")).toBeDefined();

    // F16 SOA timer bounds validation: min_refresh > max_refresh rejected locally.
    await paste(user, screen.getByLabelText("Minimum refresh"), "7200");
    await paste(user, screen.getByLabelText("Maximum refresh"), "3600");
    await user.click(screen.getByLabelText("Enable DNS UPDATE forwarding"));
    await user.click(await button("Save transfer configuration"));
    expect(screen.getByText("Cannot exceed max refresh.")).toBeDefined();
    expect(screen.getByText("Enter at least one allowed CIDR or require TSIG.")).toBeDefined();

    // Fix timer bounds + UPDATE forwarding + ZONEMD + allow_notify rule -> save succeeds.
    await user.clear(screen.getByLabelText("Minimum refresh"));
    await paste(user, screen.getByLabelText("Minimum refresh"), "120");
    await paste(user, screen.getByLabelText("Minimum retry"), "60");
    await paste(user, screen.getByLabelText("Maximum retry"), "600");
    await paste(user, screen.getByLabelText("Minimum expire"), "3600");
    await paste(user, screen.getByLabelText("Maximum expire"), "1209600");
    await paste(user, screen.getByLabelText("Forwarding allowed CIDRs"), "192.0.2.0/24");
    await user.click(screen.getByLabelText("Require TSIG"));
    await user.selectOptions(screen.getByLabelText("ZONEMD validation"), "enforce");
    // Empty allow_notify rule rejected inline (D-11), then fix -> save succeeds.
    await user.click(await button("Add NOTIFY rule"));
    await user.click(await button("Save transfer configuration"));
    expect(screen.getByText("Enter at least one CIDR or TSIG key.")).toBeDefined();
    await paste(user, screen.getByLabelText("NOTIFY rule 1 CIDRs"), "192.0.2.10/32");
    await user.click(await button("Save transfer configuration"));
    expect(await screen.findByText("Transfer configuration saved.")).toBeDefined();

    // Unsaved edits survive sibling Resync now action (D-04).
    await user.clear(screen.getByLabelText("Minimum refresh"));
    await paste(user, screen.getByLabelText("Minimum refresh"), "180");
    await user.click(await button("Resync now"));
    expect(await screen.findByText("Zone resynchronization triggered.")).toBeDefined();
    expect(await screen.findByText("active")).toBeDefined();
    expect(screen.getByLabelText<HTMLInputElement>("Minimum refresh").value).toBe("180");
    expect(await seriousViolations(container)).toEqual([]);

    // Verify last_error notice renders cleanly when present.
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      const response = await transport(path, init);
      if (path.endsWith("/transfer-status")) {
        const body = (await response.json()) as Record<string, unknown>;
        return Response.json({
          ...body,
          state: "error",
          last_error: "AXFR connection refused by 192.0.2.10:53",
        });
      }
      return response;
    });
    const errored = await renderAs("admin", "/zones/sec-test.example/transfers");
    expect(await errored.findByText("Last transfer error")).toBeDefined();
    expect(errored.getByText("AXFR connection refused by 192.0.2.10:53")).toBeDefined();
  });

  it("manages group profiles on secondary_catalog zones", async () => {
    await api.login("admin", simulatedPassword);
    await api.createZones({
      names: ["seccat.example"],
      kind: "secondary_catalog",
      transfer: {
        primaries: [{ address: "192.0.2.10", transport: "tcp" }],
      },
    });

    const { user, container } = await renderAs("admin", "/zones/seccat.example/transfers");
    expect(await screen.findByText("Secondary catalog")).toBeDefined();

    await user.click(await button("Add group profile"));
    await paste(user, screen.getByLabelText("Group 1 name"), "eu");
    await user.selectOptions(screen.getByLabelText("Group 1 ZONEMD validation"), "warn");
    await paste(user, screen.getByLabelText("Group 1 primaries"), "192.0.2.20:53");
    await paste(user, screen.getByLabelText("Group 1 min refresh"), "60");
    await paste(user, screen.getByLabelText("Group 1 max refresh"), "3600");
    await user.click(await button("Save transfer configuration"));
    expect(await screen.findByText("Transfer configuration saved.")).toBeDefined();

    const saved = await api.zone("seccat.example", new AbortController().signal);
    expect(saved.transfer?.group_profiles).toEqual([
      {
        group: "eu",
        primaries: [{ address: "192.0.2.20", port: 53 }],
        zonemd_validation: "warn",
        min_refresh: 60,
        max_refresh: 3600,
      },
    ]);
    expect(await seriousViolations(container)).toEqual([]);
  });

  it("preserves group_profile XoT/TSIG/TLS/ACL/forwarding fields on secondary_catalog save", async () => {
    await api.login("admin", simulatedPassword);
    await api.createZones({
      names: ["seccat-preserve.example"],
      kind: "secondary_catalog",
      transfer: {
        primaries: [{ address: "192.0.2.10", transport: "tcp" }],
      },
    });
    // D-0067: TSIG keys referenced in transfer config must belong to the zone and not be acme_only.
    await api.createTsigKey("seccat-preserve.example", {
      name: "xfr",
      algorithm: "hmac-sha256",
      acme_only: false,
      acme_name: null,
      expires_at: null,
    });
    await api.createTsigKey("seccat-preserve.example", {
      name: "notify",
      algorithm: "hmac-sha256",
      acme_only: false,
      acme_name: null,
      expires_at: null,
    });
    const created = await api.zone("seccat-preserve.example", new AbortController().signal);
    const richProfile = {
      group: "secure-eu",
      primaries: [
        {
          address: "192.0.2.25",
          port: 853,
          transport: "dot" as const,
          tsig_key_name: "xfr.seccat-preserve.example",
          sni: "ns1.example.net",
          cert_sha256: "a".repeat(64),
        },
      ],
      allow_notify: [
        { cidrs: ["192.0.2.0/24"], tsig_key_names: ["notify.seccat-preserve.example"] },
      ],
      allow_transfer: [{ cidrs: ["198.51.100.0/24"], transports: ["xot" as const] }],
      update_forwarding: {
        enabled: true,
        allow_cidrs: ["192.0.2.0/24"],
        require_tsig: true,
        target_primary: "192.0.2.25",
        transport: "dot" as const,
        timeout_seconds: 15,
      },
      zonemd_validation: "enforce" as const,
      minimum_refresh: 120,
    };
    await api.setZoneTransfer(created, {
      transfer: {
        primaries: [{ address: "192.0.2.10", transport: "tcp" }],
        group_profiles: [richProfile],
      },
    });

    const { user } = await renderAs("admin", "/zones/seccat-preserve.example/transfers");
    expect(await screen.findByText("Secondary catalog")).toBeDefined();
    // D-06: legacy minimum_refresh initializes the min refresh input and stays minimum_refresh if untouched.
    expect(screen.getByLabelText<HTMLInputElement>("Group 1 min refresh").value).toBe("120");
    // Edit an unrelated top-level setting (ZONEMD validation) and save.
    await user.selectOptions(screen.getByLabelText("ZONEMD validation"), "warn");
    await user.click(await button("Save transfer configuration"));
    expect(await screen.findByText("Transfer configuration saved.")).toBeDefined();

    const after = await api.zone("seccat-preserve.example", new AbortController().signal);
    expect(after.transfer?.zonemd_validation).toBe("warn");
    expect(after.transfer?.group_profiles).toEqual([richProfile]);
  });

  it("detects concurrent changes to hidden preserved group_profiles fields on 412 (D2-02)", async () => {
    await api.login("admin", simulatedPassword);
    await api.createZones({
      names: ["seccat-conflict.example"],
      kind: "secondary_catalog",
      transfer: {
        primaries: [{ address: "192.0.2.10", transport: "tcp" }],
      },
    });
    await api.createTsigKey("seccat-conflict.example", {
      name: "xfr",
      algorithm: "hmac-sha256",
      acme_only: false,
      acme_name: null,
      expires_at: null,
    });
    const created = await api.zone("seccat-conflict.example", new AbortController().signal);
    const initialPrimary = {
      address: "192.0.2.25",
      port: 853,
      transport: "dot" as const,
      tsig_key_name: "xfr.seccat-conflict.example",
      sni: "ns1.example.net",
      cert_sha256: "a".repeat(64),
    };
    const initialProfile = {
      group: "eu",
      primaries: [initialPrimary],
      allow_notify: [{ cidrs: ["192.0.2.0/24"] }],
      allow_transfer: [{ cidrs: ["198.51.100.0/24"], transports: ["xot" as const] }],
      update_forwarding: {
        enabled: true,
        allow_cidrs: ["192.0.2.0/24"],
        require_tsig: true,
        target_primary: "192.0.2.25",
        transport: "dot" as const,
        timeout_seconds: 15,
      },
      zonemd_validation: "enforce" as const,
    };
    await api.setZoneTransfer(created, {
      transfer: {
        primaries: [{ address: "192.0.2.10", transport: "tcp" }],
        group_profiles: [initialProfile],
      },
    });

    const { user } = await renderAs("admin", "/zones/seccat-conflict.example/transfers");
    expect(await screen.findByText("Secondary catalog")).toBeDefined();

    // Admin makes the form dirty by changing top-level ZONEMD validation.
    await user.selectOptions(screen.getByLabelText("ZONEMD validation"), "warn");

    // Another operator concurrently changes ONLY hidden preserved fields inside group_profiles
    // (allow_transfer, allow_notify, update_forwarding, and primary cert_sha256).
    const concurrentProfile = {
      ...initialProfile,
      primaries: [{ ...initialPrimary, cert_sha256: "b".repeat(64) }],
      allow_notify: [{ cidrs: ["203.0.113.0/24"] }],
      allow_transfer: [{ cidrs: ["203.0.113.0/24"], transports: ["xoq" as const] }],
      update_forwarding: { ...initialProfile.update_forwarding, timeout_seconds: 30 },
    };
    const latest = await api.zone("seccat-conflict.example", new AbortController().signal);
    await api.setZoneTransfer(latest, {
      transfer: {
        primaries: [{ address: "192.0.2.10", transport: "tcp" }],
        group_profiles: [concurrentProfile],
      },
    });

    // Save hits 412; clicking "Read what is there now" MUST activate serverTransferChanged notice.
    await user.click(await button("Save transfer configuration"));
    expect(await screen.findByText("Could not save transfer configuration")).toBeDefined();
    await user.click(await button("Read what is there now"));
    await waitFor(() => {
      expect(screen.queryByText("Could not save transfer configuration")).toBeNull();
    });
    expect(screen.getByText("Current transfer configuration read from the server")).toBeDefined();

    // Resetting to server values adopts the concurrent hidden fields instead of overwriting them.
    await user.click(await button("Reset form to server values"));
    expect(screen.queryByText("Current transfer configuration read from the server")).toBeNull();
    await user.selectOptions(screen.getByLabelText("ZONEMD validation"), "warn");
    await user.click(await button("Save transfer configuration"));
    expect(await screen.findByText("Transfer configuration saved.")).toBeDefined();

    const finalZone = await api.zone("seccat-conflict.example", new AbortController().signal);
    expect(finalZone.transfer?.zonemd_validation).toBe("warn");
    expect(finalZone.transfer?.group_profiles).toEqual([concurrentProfile]);
  });

  it("handles legacy minimum_refresh editing/clearing, secondary read-only ACL summary, and catalog sibling preservation", async () => {
    await api.login("admin", simulatedPassword);
    await api.createZones({
      names: ["sec-legacy.example"],
      kind: "secondary",
      transfer: {
        primaries: [{ address: "192.0.2.10", transport: "tcp" }],
        allow_transfer: [{ cidrs: ["198.51.100.0/24"] }],
        allow_notify: [{ cidrs: ["192.0.2.10/32"] }],
        minimum_refresh: 300,
      },
    });
    await api.setPermission("viewer", "sec-legacy.example", "viewer", null);

    // D-06 + D-11: Viewer read-only summary on secondary displays Allow transfer/NOTIFY rules and effective min_refresh.
    const viewerView = await renderAs("viewer", "/zones/sec-legacy.example/transfers");
    expect(await screen.findByText("Allow transfer rules")).toBeDefined();
    expect(screen.getByText("Allow NOTIFY rules")).toBeDefined();
    expect(screen.getByText(/refresh 300–0s/)).toBeDefined();
    viewerView.unmount();

    // D-06: Admin sees 300 in Minimum refresh, validates against max_refresh, clears legacy, and edits to min_refresh.
    const adminView = await renderAs("admin", "/zones/sec-legacy.example/transfers");
    const minRefInput = await screen.findByLabelText<HTMLInputElement>("Minimum refresh");
    expect(minRefInput.value).toBe("300");
    await paste(adminView.user, screen.getByLabelText("Maximum refresh"), "100");
    await adminView.user.click(await button("Save transfer configuration"));
    expect(screen.getByText("Cannot exceed max refresh.")).toBeDefined();

    // Clearing Minimum refresh clears both min_refresh and legacy minimum_refresh.
    await adminView.user.clear(minRefInput);
    await adminView.user.clear(screen.getByLabelText("Maximum refresh"));
    await adminView.user.click(await button("Save transfer configuration"));
    expect(await screen.findByText("Transfer configuration saved.")).toBeDefined();
    let updated = await api.zone("sec-legacy.example", new AbortController().signal);
    expect(updated.transfer?.min_refresh).toBeUndefined();
    expect(updated.transfer?.minimum_refresh).toBeUndefined();

    // Editing Minimum refresh writes canonical min_refresh.
    await paste(adminView.user, screen.getByLabelText("Minimum refresh"), "240");
    await adminView.user.click(await button("Save transfer configuration"));
    expect(await screen.findByText("Transfer configuration saved.")).toBeDefined();
    updated = await api.zone("sec-legacy.example", new AbortController().signal);
    expect(updated.transfer?.min_refresh).toBe(240);
    expect(updated.transfer?.minimum_refresh).toBeUndefined();
    adminView.unmount();

    // D-04: Adding/removing catalog members (sibling actions bumping zone.version) preserves dirty transfer draft.
    await api.createZones({
      names: ["cat-sibling.example"],
      kind: "catalog",
      nameservers: ["ns1.example.net."],
      contact: "hostmaster.example.net.",
    });
    const catView = await renderAs("admin", "/zones/cat-sibling.example/transfers");
    await screen.findByText("This catalog zone has no member zones.");
    await catView.user.click(await button("Add transfer rule"));
    await paste(catView.user, screen.getByLabelText("Transfer rule 1 CIDRs"), "198.51.100.0/24");
    await paste(catView.user, screen.getByLabelText("Member zone"), "m1.example");
    await catView.user.click(await button("Add member"));
    expect(await screen.findByText("Catalog member m1.example saved.")).toBeDefined();
    expect(screen.getByLabelText<HTMLTextAreaElement>("Transfer rule 1 CIDRs").value).toBe(
      "198.51.100.0/24",
    );
    await catView.user.click(await button("Save transfer configuration"));
    expect(await screen.findByText("Transfer configuration saved.")).toBeDefined();
  });

  it("manages catalog members, COO, and deletion confirmation on catalog zones", async () => {
    await api.login("admin", simulatedPassword);
    await api.createZones({
      names: ["cat-test.example"],
      kind: "catalog",
      nameservers: ["ns1.example.net."],
      contact: "hostmaster.example.net.",
    });

    const { user, container } = await renderAs("admin", "/zones/cat-test.example/transfers");
    expect(await screen.findByText("This catalog zone has no member zones.")).toBeDefined();

    // Blank member zone rejected locally.
    await user.click(await button("Add member"));
    expect(screen.getByText("Enter a member zone name.")).toBeDefined();

    // Add member with group + COO.
    await paste(user, screen.getByLabelText("Member zone"), "m1.example");
    await paste(user, screen.getByLabelText("Group"), "eu");
    await paste(user, screen.getByLabelText("Change of Ownership (COO)"), "new-cat.example");
    await user.click(await button("Add member"));
    expect(await screen.findByText("Catalog member m1.example saved.")).toBeDefined();
    expect(await screen.findByText("new-cat.example")).toBeDefined();
    expect(screen.getByRole("table", { name: "Catalog members" })).toBeDefined();
    expect(await seriousViolations(container)).toEqual([]);

    // Update COO to clear it.
    await user.clear(screen.getByLabelText("Change of Ownership (COO)"));
    await user.click(await button("Update COO"));
    expect(await screen.findByText("Catalog Change of Ownership cleared.")).toBeDefined();

    // Remove member via ConfirmDialog.
    await user.click(await button("Remove member m1.example"));
    const confirm = await inDialog("Remove catalog member");
    await user.click(confirm.getByRole("button", { name: "Remove member" }));
    expect(await screen.findByText("Catalog member m1.example removed.")).toBeDefined();
    expect(await screen.findByText("This catalog zone has no member zones.")).toBeDefined();
  });

  it("preserves typed cooInput across 412 conflict and Read what is there now in CatalogMembersSection (D3-L1)", async () => {
    await api.login("admin", simulatedPassword);
    await api.createZones({
      names: ["cat-coo-412.example"],
      kind: "catalog",
      nameservers: ["ns1.example.net."],
      contact: "hostmaster.example.net.",
    });
    const created = await api.zone("cat-coo-412.example", new AbortController().signal);
    await api.addCatalogMember(created, {
      zone: "m1.example",
      coo: "initial-cat.example",
    });

    const { user, container } = await renderAs("admin", "/zones/cat-coo-412.example/transfers");
    const cooField = await screen.findByLabelText<HTMLInputElement>("Change of Ownership (COO)");
    expect(cooField.value).toBe("initial-cat.example");

    // 1. Operator edits COO input, while another operator concurrently changes COO on the server.
    await user.clear(cooField);
    await paste(user, cooField, "mine-cat.example");

    const latest = await api.zone("cat-coo-412.example", new AbortController().signal);
    await api.addCatalogMember(latest, {
      zone: "m1.example",
      coo: "theirs-cat.example",
    });

    // Update COO hits 412; clicking "Read what is there now" reloads server COO without wiping cooInput.
    await user.click(await button("Update COO"));
    expect(await screen.findByText("Could not update Change of Ownership")).toBeDefined();
    await user.click(await button("Read what is there now"));
    await waitFor(() => {
      expect(screen.queryByText("Could not update Change of Ownership")).toBeNull();
    });

    // Server's current COO is shown above and in the disputed hint, while typed cooInput survives.
    expect(
      await screen.findByText(/Current value on the server:.*theirs-cat\.example/),
    ).toBeDefined();
    expect(cooField.value).toBe("mine-cat.example");
    expect(await seriousViolations(container)).toEqual([]);

    // Retrying Update COO directly succeeds with the preserved value without retyping.
    await user.click(await button("Update COO"));
    expect(await screen.findByText("Catalog Change of Ownership updated.")).toBeDefined();
    expect(screen.queryByText(/Current value on the server:/)).toBeNull();
    const afterUpdate = await api.catalogMembers(
      "cat-coo-412.example",
      new AbortController().signal,
    );
    expect(plain(afterUpdate.coo)).toBe("mine-cat.example");

    // 2. When cooInput was NOT edited, a concurrent server COO update syncs cooInput normally on reload.
    await paste(user, screen.getByLabelText("Member zone"), "m2.example");
    const latest2 = await api.zone("cat-coo-412.example", new AbortController().signal);
    await api.addCatalogMember(latest2, {
      zone: "m1.example",
      coo: "synced-cat.example",
    });
    await user.click(await button("Add member"));
    expect(await screen.findByText("Could not update catalog members")).toBeDefined();
    await user.click(await button("Read what is there now"));
    await waitFor(() => {
      expect(screen.queryByText("Could not update catalog members")).toBeNull();
    });
    await waitFor(() => {
      expect(cooField.value).toBe("synced-cat.example");
    });
    expect(screen.getByLabelText<HTMLInputElement>("Member zone").value).toBe("m2.example");
  });

  it("displays NotifyResult.error without false success toast and disables NOTIFY/Resync on disabled zones (D5-01)", async () => {
    // 1. TransfersPage: NotifyResult.error renders danger alert (with Untrusted/Bidi isolation) and NO green toast.
    const spy = vi.spyOn(api, "notifyZone").mockResolvedValueOnce({
      zone: "example.net" as never,
      sent: 0,
      notify_failed: 0,
      error: "zone example.net. is disabled" as never,
    });
    const t1 = await renderAs("admin", "/zones/example.net/transfers");
    await t1.user.click(await button("Send NOTIFY"));
    expect(await screen.findByText("Could not send NOTIFY")).toBeDefined();
    expect(screen.getByText(/zone example\.net\. is disabled/)).toBeDefined();
    expect(screen.queryByText(/NOTIFY sent to/)).toBeNull();
    expect(await seriousViolations(t1.container)).toEqual([]);
    t1.unmount();

    // 2. SettingsPage: NotifyResult.error also renders danger alert and NO green toast.
    spy.mockResolvedValueOnce({
      zone: "example.net" as never,
      sent: 0,
      notify_failed: 0,
      error: "transfer manager closed" as never,
    });
    const s1 = await renderAs("admin", "/zones/example.net/settings");
    await s1.user.click(await button("Send NOTIFY"));
    expect(await screen.findByText("Could not send NOTIFY")).toBeDefined();
    expect(screen.getByText(/transfer manager closed/)).toBeDefined();
    expect(screen.queryByText(/NOTIFY sent to/)).toBeNull();
    s1.unmount();
    spy.mockRestore();

    // 3. Disabled primary zone disables Send NOTIFY in both TransfersPage and SettingsPage.
    await api.login("admin", simulatedPassword);
    const prim = await api.zone("example.net", new AbortController().signal);
    await api.setZoneOptions(prim, { disabled: true });

    const t2 = await renderAs("admin", "/zones/example.net/transfers");
    const notifyBtnTransfers = await button("Send NOTIFY");
    expect(notifyBtnTransfers.hasAttribute("disabled")).toBe(true);
    expect(
      screen.getByText("This zone is disabled. Enable it before sending NOTIFY."),
    ).toBeDefined();
    t2.unmount();

    const s2 = await renderAs("admin", "/zones/example.net/settings");
    const notifyBtnSettings = await button("Send NOTIFY");
    expect(notifyBtnSettings.hasAttribute("disabled")).toBe(true);
    expect(
      screen.getByText("This zone is disabled. Enable it before sending NOTIFY."),
    ).toBeDefined();
    s2.unmount();

    // 4. Disabled secondary zone disables Resync now in both TransfersPage and SettingsPage.
    await api.createZones({
      names: ["sec-dis110.example"],
      kind: "secondary",
      transfer: {
        primaries: [{ address: "198.51.100.10", port: 53, transport: "tcp" }],
      },
    });
    const sec = await api.zone("sec-dis110.example", new AbortController().signal);
    await api.setZoneOptions(sec, { disabled: true });

    const t3 = await renderAs("admin", "/zones/sec-dis110.example/transfers");
    const resyncBtnTransfers = await button("Resync now");
    expect(resyncBtnTransfers.hasAttribute("disabled")).toBe(true);
    expect(
      screen.getByText("This zone is disabled. Enable it before resynchronizing."),
    ).toBeDefined();
    t3.unmount();

    const s3 = await renderAs("admin", "/zones/sec-dis110.example/settings");
    const resyncBtnSettings = await button("Resync now");
    expect(resyncBtnSettings.hasAttribute("disabled")).toBe(true);
    expect(
      screen.getByText("This zone is disabled. Enable it before resynchronizing."),
    ).toBeDefined();
    s3.unmount();
  });
});
