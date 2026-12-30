import { act, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { api } from "../../api/client";
import * as transportModule from "../../api/transport";
import type { GenerateRuleCreateResult, ZoneKind } from "../../api/types";
import { scenario } from "../../mock/scenario";
import { simulatedPassword } from "../../mock/state";
import { seriousViolations } from "../../test/axe";
import { paste, renderAs } from "../../test/render";
import { untrusted } from "../../untrusted";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("Generate ($GENERATE) zone tab (F21)", () => {
  it("shows own and inherited paired rules, warnings, and D-0067 redaction for viewers", async () => {
    const adminView = await renderAs("admin", "/zones/example.net/generate");
    expect(
      await screen.findByRole("heading", { level: 1, name: "example.net Generate ($GENERATE)" }),
    ).toBeDefined();
    expect(await screen.findByRole("table", { name: "$GENERATE rules" })).toBeDefined();
    expect(
      await screen.findByText(/\$GENERATE 1-50 app-\$ 300 IN CNAME lb\.example\.net\./),
    ).toBeDefined();
    expect(await screen.findByText("Inherited pair")).toBeDefined();
    expect(await screen.findByRole("link", { name: "2.0.192.in-addr.arpa" })).toBeDefined();
    // example.net has DNSSEC active + NSEC3, so RFC 4470 warning is displayed.
    expect(await screen.findByText("RFC 4470 NSEC active")).toBeDefined();
    expect(await screen.findByRole("button", { name: "New rule" })).toBeDefined();
    expect(
      await screen.findByRole("button", { name: "Edit generate rule gen-fwd-1" }),
    ).toBeDefined();
    expect(await seriousViolations(adminView.container)).toEqual([]);
    adminView.unmount();

    // Viewer cannot see write actions and does not see 2.0.192.in-addr.arpa source_zone (D-0067).
    const viewerRender = await renderAs("viewer", "/zones/example.net/generate");
    expect(await screen.findByText("Inherited pair")).toBeDefined();
    expect(await screen.findByText("From another zone (read-only)")).toBeDefined();
    expect(screen.queryByRole("button", { name: "New rule" })).toBeNull();
    expect(screen.queryByRole("link", { name: "2.0.192.in-addr.arpa" })).toBeNull();
    expect(await seriousViolations(viewerRender.container)).toEqual([]);
  });

  it("gates write buttons by view editor role + manage_generate capability and respects explicit views", async () => {
    // Editor on example.net has manage_generate: false by default -> cannot create/edit rules.
    const editorDefault = await renderAs("editor", "/zones/example.net/generate");
    expect(await screen.findByRole("table", { name: "$GENERATE rules" })).toBeDefined();
    expect(screen.queryByRole("button", { name: "New rule" })).toBeNull();
    expect(screen.queryByRole("button", { name: /^Edit generate rule/ })).toBeNull();
    expect(await seriousViolations(editorDefault.container)).toEqual([]);
    editorDefault.unmount();

    // Grant manage_generate with views_mode: "explicit" (editor on internal only, no @default).
    await api.login("admin", simulatedPassword);
    const curPerm = await api.getPermission("editor", "example.net");
    await api.setPermission(
      "editor",
      "example.net",
      {
        role: "editor",
        views_mode: "explicit",
        views: [{ view: "internal", role: "editor" }],
        capabilities: {
          manage_dnssec: false,
          manage_views: false,
          manage_transfers: false,
          manage_tsig: true,
          manage_groups_binding: true,
          manage_generate: true,
          manage_options: false,
        },
      },
      curPerm,
    );

    const scoped = await renderAs("editor", "/zones/example.net/generate");
    await waitFor(() => {
      expect(scoped.router.state.location.search).toBe("?view=internal");
    });
    expect(await within(scoped.container).findByRole("button", { name: "New rule" })).toBeDefined();
    expect(await seriousViolations(scoped.container)).toEqual([]);
  });

  it("creates rules via BIND syntax (raw & structured) and CIDR with paginated linked_zone (>100 zones) and 5+5 Live Preview", async () => {
    const { user, container } = await renderAs("admin", "/zones/2.0.192.in-addr.arpa/generate");
    await screen.findByRole("table", { name: "$GENERATE rules" });

    // Open New rule modal, toggle CIDR block + Auto-link, verify >100 zones loaded (tenant-110.example.net).
    await user.click(await screen.findByRole("button", { name: "New rule" }));
    const dlg = within(await screen.findByRole("dialog", { name: "New $GENERATE rule" }));

    await user.click(dlg.getByLabelText("CIDR block"));
    await paste(user, dlg.getByLabelText("CIDR prefix"), "192.0.2.0/26");
    await paste(user, dlg.getByLabelText("Hostname template"), "pool-{ip-dash}.example.net.");
    await user.click(dlg.getByLabelText("Auto-link forward/reverse zone"));

    // Wait for paginated loadAllZones to populate tenant-110.example.net (past page 1 limit of 100).
    const linkedSelect = await dlg.findByLabelText("Linked zone");
    await waitFor(() => {
      expect(
        within(linkedSelect).queryByRole("option", { name: "tenant-110.example.net" }),
      ).not.toBeNull();
    });
    expect(
      dlg.getByLabelText<HTMLInputElement>("Suppress paired synthesis on explicit override")
        .checked,
    ).toBe(true);
    await user.selectOptions(linkedSelect, "example.net");

    // Live Preview (POST ?dry_run=true): shows first 5 + last 5 on both primary and paired zones.
    await user.click(dlg.getByRole("button", { name: "Preview samples" }));
    expect(await dlg.findByText(/64 entries/)).toBeDefined();
    expect(
      await dlg.findByRole("table", { name: "Primary zone (2.0.192.in-addr.arpa)" }),
    ).toBeDefined();
    expect(await dlg.findByRole("table", { name: "Paired zone (example.net)" })).toBeDefined();
    expect(
      await dlg.findByText("Preview only — no records were written to the zone."),
    ).toBeDefined();
    expect(await seriousViolations(container)).toEqual([]);

    // Switch to BIND syntax + raw directive, preview again, and create.
    await user.click(dlg.getByLabelText("BIND syntax"));
    await user.click(dlg.getByLabelText("Use raw BIND $GENERATE directive"));
    await paste(
      user,
      dlg.getByLabelText("BIND $GENERATE directive"),
      "$GENERATE 100-120 $ 600 IN PTR raw-$.example.net.",
    );
    await user.click(dlg.getByLabelText("Auto-link forward/reverse zone"));
    await paste(user, dlg.getByLabelText("Comment"), "Raw directive rule");
    await user.click(dlg.getByRole("button", { name: "Preview samples" }));
    expect(await dlg.findByText(/21 entries/)).toBeDefined();
    await user.click(dlg.getByRole("button", { name: "Create rule" }));
    expect(await screen.findByText("$GENERATE rule created (21 entries).")).toBeDefined();
    expect(
      await screen.findByText(/\$GENERATE 100-120 \$ 600 IN PTR raw-\$\.example\.net\./),
    ).toBeDefined();
  });

  it("handles 412 version_conflict inside open Edit modal and resyncs If-Match via Read what is there now", async () => {
    const { user, container } = await renderAs("admin", "/zones/example.net/generate");
    await user.click(await screen.findByRole("button", { name: "Edit generate rule gen-fwd-1" }));
    const dlg = within(
      await screen.findByRole("dialog", { name: "Edit $GENERATE rule gen-fwd-1" }),
    );

    const stopField = dlg.getByLabelText("Stop");
    await user.clear(stopField);
    await paste(user, stopField, "60");
    await user.clear(dlg.getByLabelText("Comment"));
    await paste(user, dlg.getByLabelText("Comment"), "My updated comment");

    scenario.set({ conflictNext: true });
    await user.click(dlg.getByRole("button", { name: "Save rule" }));
    expect(await dlg.findByText("Could not save the rule")).toBeDefined();
    expect(await dlg.findByText("Current directive")).toBeDefined();
    expect(await dlg.findByText("Current priority")).toBeDefined();
    expect(await seriousViolations(container)).toEqual([]);

    // Click "Read what is there now" -> refreshes If-Match inside the open modal and keeps typed values.
    await user.click(dlg.getByRole("button", { name: "Read what is there now" }));
    await waitFor(() => {
      expect(dlg.queryByText("Could not save the rule")).toBeNull();
    });
    expect(dlg.getByLabelText<HTMLInputElement>("Stop").value).toBe("60");
    expect(dlg.getByLabelText<HTMLInputElement>("Comment").value).toBe("My updated comment");

    // Saving again succeeds with refreshed version.
    await user.click(dlg.getByRole("button", { name: "Save rule" }));
    expect(await screen.findByText("$GENERATE rule saved.")).toBeDefined();
    expect(await screen.findByText(/1-60/)).toBeDefined();

    // Delete the rule cleanly.
    await user.click(await screen.findByRole("button", { name: "Delete generate rule gen-fwd-1" }));
    const delDlg = within(await screen.findByRole("dialog", { name: "Delete $GENERATE rule" }));
    await user.click(delDlg.getByRole("button", { name: "Delete rule" }));
    expect(await screen.findByText("$GENERATE rule deleted.")).toBeDefined();
  });

  it("simulates IP/FQDN precedence and opens pre-filled 1-click explicit override on RecordsPage", async () => {
    const { user, container } = await renderAs("admin", "/zones/2.0.192.in-addr.arpa/generate");
    await screen.findByRole("table", { name: "$GENERATE rules" });

    // 1. Test IP synthesized by $GENERATE -> shows $GENERATE badge, paired preview, and 1-click override button.
    const simInput = await screen.findByLabelText("IP address or FQDN");
    await paste(user, simInput, "192.0.2.42");
    await user.click(screen.getByRole("button", { name: "Test" }));
    const simRegion = within(await screen.findByRole("region", { name: "Simulation result" }));
    expect((await simRegion.findAllByText("$GENERATE")).length).toBeGreaterThanOrEqual(1);
    expect(
      (await simRegion.findAllByText(/host-42\.example\.net\./)).length,
    ).toBeGreaterThanOrEqual(1);
    expect(await simRegion.findByText("Paired zone:")).toBeDefined();
    expect(await simRegion.findByText("host-42.example.net (A)")).toBeDefined();
    expect(await seriousViolations(container)).toEqual([]);

    // 2. Test IP with existing explicit override (192.0.2.10 -> www.example.net.).
    await user.clear(simInput);
    await paste(user, simInput, "192.0.2.10");
    await user.click(screen.getByRole("button", { name: "Test" }));
    expect(await simRegion.findByText("Explicit override")).toBeDefined();
    expect(await simRegion.findByText(/www\.example\.net\./)).toBeDefined();
    expect(simRegion.queryByRole("button", { name: "Create explicit override" })).toBeNull();

    // 3. Test 192.0.2.42 again and click 1-click "Create explicit override".
    await user.clear(simInput);
    await paste(user, simInput, "192.0.2.42");
    await user.click(screen.getByRole("button", { name: "Test" }));
    await user.click(await simRegion.findByRole("button", { name: "Create explicit override" }));

    // RecordsPage opens with RecordDialog pre-filled for 42 PTR!
    const recDlg = within(await screen.findByRole("dialog", { name: "Override 42 PTR locally" }));
    expect(
      await recDlg.findByText(/overriding the dynamic answer synthesized by \$GENERATE/),
    ).toBeDefined();
    const targetInput = recDlg.getByLabelText("Name");
    await user.clear(targetInput);
    await paste(user, targetInput, "mail.example.net.");
    await user.click(recDlg.getByRole("button", { name: "Add to pending changes" }));
    await user.click(await screen.findByRole("button", { name: "Save changes" }));
    expect(await screen.findByText("1 change saved.")).toBeDefined();

    // Compact banner is shown on RecordsPage when generate_rule_count > 0.
    expect(await screen.findByText(/1 dynamic \$GENERATE rule is active/)).toBeDefined();
    await user.click(await screen.findByRole("link", { name: "Manage $GENERATE rules" }));
    expect(
      await screen.findByRole("heading", {
        level: 1,
        name: "2.0.192.in-addr.arpa Generate ($GENERATE)",
      }),
    ).toBeDefined();

    // Re-test 192.0.2.42: now Explicit override wins!
    const simInputAgain = await screen.findByLabelText("IP address or FQDN");
    await paste(user, simInputAgain, "192.0.2.42");
    await user.click(screen.getByRole("button", { name: "Test" }));
    const simAgain = within(await screen.findByRole("region", { name: "Simulation result" }));
    expect(await simAgain.findByText("Explicit override")).toBeDefined();
    expect(await simAgain.findByText(/mail\.example\.net\./)).toBeDefined();
  });

  it("hides the Generate ($GENERATE) tab and shows info notice on non-primary zones", async () => {
    const origZone = api.zone.bind(api);
    for (const kind of ["secondary", "catalog", "secondary_catalog"] as ZoneKind[]) {
      vi.spyOn(api, "zone").mockImplementation(async (name, signal) => {
        const z = await origZone(name, signal);
        return { ...z, kind };
      });
      const rendered = await renderAs("admin", "/zones/example.net/generate");
      expect(
        await within(rendered.container).findByText(
          "Dynamic $GENERATE rules only apply to primary zones",
        ),
      ).toBeDefined();
      expect(
        within(rendered.container).queryByRole("link", { name: "Generate ($GENERATE)" }),
      ).toBeNull();
      expect(await seriousViolations(rendered.container)).toEqual([]);
      rendered.unmount();
      vi.restoreAllMocks();
    }
  });

  it("aborts and ignores an in-flight Live Preview response when a form field is edited", async () => {
    let previewSignal: AbortSignal | undefined;
    let resolvePreview!: (value: GenerateRuleCreateResult) => void;
    const origCreate = api.createGenerateRule.bind(api);
    vi.spyOn(api, "createGenerateRule").mockImplementation((zone, input, options) => {
      if (options?.dryRun) {
        previewSignal = options.signal;
        return new Promise<GenerateRuleCreateResult>((resolve) => {
          resolvePreview = resolve;
        });
      }
      return origCreate(zone, input, options);
    });

    const { user } = await renderAs("admin", "/zones/example.net/generate");
    await user.click(await screen.findByRole("button", { name: "New rule" }));
    const dlg = within(await screen.findByRole("dialog", { name: "New $GENERATE rule" }));

    await paste(user, dlg.getByLabelText("RDATA template (RHS)"), "192.0.2.$");
    await user.click(dlg.getByRole("button", { name: "Preview samples" }));
    await waitFor(() => {
      expect(previewSignal).toBeDefined();
    });
    expect(previewSignal?.aborted).toBe(false);

    // Edit a field while the dry_run request is still in flight -> aborts it immediately.
    const stopInput = dlg.getByLabelText("Stop");
    await user.clear(stopInput);
    await paste(user, stopInput, "10");
    expect(previewSignal?.aborted).toBe(true);

    // Even if the stale promise resolves late, stale samples must NOT appear.
    await act(async () => {
      resolvePreview({
        dry_run: true,
        rule: {
          id: "preview",
          zone: untrusted("example.net"),
          view: null,
          priority: 0,
          disabled: false,
          comment: null,
          mode: "range",
          start: 1,
          stop: 254,
          step: 1,
          lhs: untrusted("host-$"),
          ttl: 3600,
          type: "A",
          rhs: untrusted("192.0.2.$"),
          directive: untrusted("$GENERATE 1-254 host-$ 3600 IN A 192.0.2.$"),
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
          range_count: 254,
          range_exact: true,
          version: null,
        },
        samples: [
          {
            position: "last",
            name: untrusted("stale-254.example.net."),
            type: "A",
            ttl: 3600,
            records: [untrusted("192.0.2.254")],
          },
        ],
        paired_samples: [],
        warnings: [],
      });
      await Promise.resolve();
    });

    expect(dlg.queryByText(/stale-254\.example\.net\./)).toBeNull();
    expect(dlg.queryByText("Preview only — no records were written to the zone.")).toBeNull();
  });

  it("clears GenerateSimulator results and errors when switching ?view=", async () => {
    const { user } = await renderAs("admin", "/zones/example.net/generate");
    await screen.findByRole("table", { name: "$GENERATE rules" });

    // Run a simulation in Default view.
    await paste(user, await screen.findByLabelText("IP address or FQDN"), "app-1.example.net");
    await user.click(screen.getByRole("button", { name: "Test" }));
    const sim = within(await screen.findByRole("region", { name: "Simulation result" }));
    expect(await sim.findByText("$GENERATE")).toBeDefined();
    expect(await sim.findByRole("button", { name: "Create explicit override" })).toBeDefined();

    // Switch View selector to "internal" -> simulator must reset completely.
    await user.selectOptions(await screen.findByLabelText("View"), "internal");
    await waitFor(() => {
      expect(screen.queryByRole("region", { name: "Simulation result" })).toBeNull();
    });
    expect(screen.queryByRole("button", { name: "Create explicit override" })).toBeNull();
    expect(screen.getByLabelText<HTMLInputElement>("IP address or FQDN").value).toBe("");
  });

  it("rejects integers above MAX_SAFE_INTEGER, preserves current linked_zone, clears CIDR raw directive, hides SOA override, and disables save on deleted 412", async () => {
    const { user } = await renderAs("admin", "/zones/example.net/generate");
    await screen.findByRole("table", { name: "$GENERATE rules" });

    // 1. Values above Number.MAX_SAFE_INTEGER are rejected inline without submitting.
    const createSpy = vi.spyOn(api, "createGenerateRule");
    await user.click(await screen.findByRole("button", { name: "New rule" }));
    const newDlg = within(await screen.findByRole("dialog", { name: "New $GENERATE rule" }));
    const startField = newDlg.getByLabelText("Start");
    const stopField = newDlg.getByLabelText("Stop");
    const stepField = newDlg.getByLabelText("Step");
    await user.clear(startField);
    await paste(user, startField, "9007199254740992");
    await user.clear(stopField);
    await paste(user, stopField, "9007199254740993");
    await user.clear(stepField);
    await paste(user, stepField, "9007199254740992");
    await paste(user, newDlg.getByLabelText("RDATA template (RHS)"), "192.0.2.$");
    await user.click(newDlg.getByRole("button", { name: "Create rule" }));
    expect(
      await newDlg.findByText("Start must be a non-negative whole number up to 9007199254740991."),
    ).toBeDefined();
    expect(
      await newDlg.findByText("Stop must be a non-negative whole number up to 9007199254740991."),
    ).toBeDefined();
    expect(
      await newDlg.findByText("Step must be a whole number from 1 to 9007199254740991."),
    ).toBeDefined();
    expect(createSpy).not.toHaveBeenCalled();
    await user.click(newDlg.getByRole("button", { name: "Cancel" }));
    await user.click(await screen.findByRole("button", { name: "Discard" }));
    createSpy.mockRestore();

    // 2. Editing a CIDR rule whose linked_zone is no longer in the editable zones list preserves it
    //    and switching CIDR -> raw BIND directive starts with an empty textarea (not a comment).
    const origList = api.listGenerateRules.bind(api);
    vi.spyOn(api, "listGenerateRules").mockImplementation(async (z, v, sig) => {
      const res = await origList(z, v, sig);
      return {
        ...res,
        items: [
          {
            id: "gen-cidr-legacy",
            zone: untrusted("example.net"),
            view: null,
            priority: 5,
            disabled: false,
            comment: null,
            mode: "cidr",
            cidr: "198.51.100.0/24",
            template: untrusted("node-{ip-dash}.example.net."),
            separator: untrusted("-"),
            directive: untrusted(
              "; $GENERATE-CIDR 198.51.100.0/24 3600 IN A node-{ip-dash}.example.net.",
            ),
            ttl: 3600,
            type: "A",
            linked_pair: true,
            linked_zone: untrusted("legacy-rev.in-addr.arpa"),
            linked_view: null,
            suppress_paired_override: true,
            override_mode: "rrtype",
            expand_in_xfr: false,
            inherited_pair: false,
            source_zone: null,
            source_view: null,
            status: "suspended",
            warning: untrusted("Target unavailable."),
            range_count: 256,
            range_exact: true,
            version: "v1",
          },
          ...res.items,
        ],
      };
    });
    // Trigger reload by switching view and back.
    await user.selectOptions(await screen.findByLabelText("View"), "internal");
    await user.selectOptions(await screen.findByLabelText("View"), "");
    await user.click(
      await screen.findByRole("button", { name: "Edit generate rule gen-cidr-legacy" }),
    );
    const editDlg = within(
      await screen.findByRole("dialog", { name: "Edit $GENERATE rule gen-cidr-legacy" }),
    );
    const linkedSelect = await editDlg.findByLabelText<HTMLSelectElement>("Linked zone");
    await waitFor(() => {
      expect(linkedSelect.disabled).toBe(false);
    });
    expect(linkedSelect.value).toBe("legacy-rev.in-addr.arpa");
    expect(
      within(linkedSelect).getByRole("option", { name: "legacy-rev.in-addr.arpa (current)" }),
    ).toBeDefined();

    // Switching CIDR -> BIND syntax + raw directive leaves the textarea blank.
    await user.click(editDlg.getByLabelText("BIND syntax"));
    await user.click(editDlg.getByLabelText("Use raw BIND $GENERATE directive"));
    expect(editDlg.getByLabelText<HTMLTextAreaElement>("BIND $GENERATE directive").value).toBe("");

    // 3. 412 version_conflict with current: null disables Save rule and hides Read what is there now.
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation((path, init) => {
      if (path.includes("/generate/gen-cidr-legacy") && init.method === "PUT") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              type: "about:blank",
              title: "Precondition Failed",
              status: 412,
              code: "version_conflict",
              detail: "The rule was deleted.",
              current: null,
            }),
            { status: 412, headers: { "Content-Type": "application/problem+json" } },
          ),
        );
      }
      return transport(path, init);
    });
    await paste(
      user,
      editDlg.getByLabelText("BIND $GENERATE directive"),
      "$GENERATE 1-5 web-$ 300 IN A 192.0.2.$",
    );
    await user.click(editDlg.getByLabelText("Auto-link forward/reverse zone"));
    await user.click(editDlg.getByRole("button", { name: "Save rule" }));
    expect(await editDlg.findByText("This rule was deleted on the server.")).toBeDefined();
    expect(editDlg.queryByRole("button", { name: "Read what is there now" })).toBeNull();
    expect(editDlg.getByRole("button", { name: "Save rule" }).hasAttribute("data-disabled")).toBe(
      true,
    );
    await user.click(editDlg.getByRole("button", { name: "Cancel" }));
    await user.click(await screen.findByRole("button", { name: "Discard" }));

    // 4. Simulator hides Create explicit override when result type is SOA.
    vi.spyOn(api, "previewGenerateRule").mockResolvedValueOnce({
      qname: untrusted("example.net"),
      type: "SOA",
      source: "generate",
      nodata: true,
      rrsets: [],
      matched_rule_id: "gen-fwd-1",
      inherited_pair: false,
      override_active: false,
      paired_override_suppressed: false,
      paired_preview: null,
    });
    await paste(user, await screen.findByLabelText("IP address or FQDN"), "@");
    await user.click(screen.getByRole("button", { name: "Test" }));
    const sim = within(await screen.findByRole("region", { name: "Simulation result" }));
    expect(await sim.findByText("$GENERATE")).toBeDefined();
    expect(sim.queryByRole("button", { name: "Create explicit override" })).toBeNull();
  });
});
