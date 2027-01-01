import { screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api } from "../../api/client";
import type { Page, Zone } from "../../api/types";
import { simulation } from "../../mock/server";
import { simulatedPassword, syntheticPem } from "../../mock/state";
import { seriousViolations } from "../../test/axe";
import { paste, renderAs } from "../../test/render";
import { untrusted } from "../../untrusted";

const sampleKeyPem = syntheticPem(["PRIVATE", "KEY"], "MIIBF23ImportedManagedKeyPayload==");

function stubDownloads() {
  const createObjectURL = vi.fn(() => "blob:f23-key");
  const revokeObjectURL = vi.fn();
  Object.defineProperty(URL, "createObjectURL", { value: createObjectURL, configurable: true });
  Object.defineProperty(URL, "revokeObjectURL", { value: revokeObjectURL, configurable: true });
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
  return { createObjectURL, revokeObjectURL };
}

afterEach(() => {
  vi.restoreAllMocks();
});

beforeEach(() => {
  simulation.setPolicy({
    require_reauth_for_download: false,
    require_encrypted_export: false,
    zone_certificates_enabled: true,
    zone_certificates_default_enabled: false,
    allow_rsa_16384_generate: false,
  });
});

describe("F23 Keys navigation, Zone Certificates, and Managed Keys vault", () => {
  it("shows all six key tabs to global administrators and renders Zone Certificates with filters and Roll account key", async () => {
    const { container, user } = await renderAs("admin", "/keys/zone-certificates");
    await screen.findByRole("heading", { level: 1, name: "Zone Certificates" });
    const nav = await screen.findByRole("navigation", { name: "Key sections" });
    expect(within(nav).getByRole("link", { name: "DNSSEC Keys" })).toBeDefined();
    expect(within(nav).getByRole("link", { name: "TSIG Keys" })).toBeDefined();
    expect(within(nav).getByRole("link", { name: "Zone Certificates" })).toBeDefined();
    expect(within(nav).getByRole("link", { name: "Managed Keys" })).toBeDefined();
    expect(within(nav).getByRole("link", { name: "Server TLS & ACME" })).toBeDefined();
    expect(within(nav).getByRole("link", { name: "System Keys" })).toBeDefined();

    await screen.findByText("ACME provider profiles & shared cluster accounts");
    expect((await screen.findAllByText(/mx1\.example\.net/)).length).toBeGreaterThan(0);
    expect(await seriousViolations(container)).toEqual([]);

    // Filter by status and zone.
    await user.selectOptions(screen.getByLabelText("Status"), "waiting_delegation");
    await screen.findByRole("link", { name: "example.org" });
    await user.selectOptions(screen.getByLabelText("Status"), "");
    await paste(user, screen.getByLabelText("Filter by zone"), "example.net");
    expect((await screen.findAllByText(/mx1\.example\.net/)).length).toBeGreaterThan(0);

    // Global Admin rolls shared ACME account key.
    await user.click(screen.getByRole("button", { name: "Roll account key for letsencrypt" }));
    const rollDlg = await screen.findByRole("dialog", {
      name: "Roll ACME account key (letsencrypt)",
    });
    await user.selectOptions(
      within(rollDlg).getByLabelText("New account key algorithm"),
      "ecdsa-p384",
    );
    await user.click(within(rollDlg).getByRole("button", { name: "Roll account key" }));
    await screen.findByText("Rolled ACME account key for profile letsencrypt.");
  });

  it("manages classical & PQC keys in Managed Keys vault: generate, import, rotate, CSR, policy edit, seed/expanded/both download, and delete", async () => {
    stubDownloads();
    const { container, user } = await renderAs("admin", "/keys/managed");
    await screen.findByRole("heading", { level: 1, name: "Managed Keys" });
    await screen.findByText("mx1-pqc");
    expect(await seriousViolations(container)).toEqual([]);

    // Filter by scope.
    await user.selectOptions(screen.getByLabelText("Scope"), "global");
    await screen.findByText("vault-mlkem-768");
    await user.selectOptions(screen.getByLabelText("Scope"), "all");

    // Generate a new PQC ML-DSA-65 zone key.
    await user.click(screen.getByRole("button", { name: "New managed key" }));
    const createDlg = await screen.findByRole("dialog", { name: "New managed key" });
    await user.selectOptions(within(createDlg).getByLabelText("Zone"), "example.net");
    await paste(user, within(createDlg).getByLabelText("Key ID"), "edge-mldsa65");
    await user.selectOptions(within(createDlg).getByLabelText("Algorithm"), "ml-dsa-65");
    await paste(
      user,
      within(createDlg).getByLabelText("Description (optional)"),
      "Edge PQC signing key",
    );
    await user.click(within(createDlg).getByRole("button", { name: "Generate key" }));
    await screen.findByText("Managed key edge-mldsa65 created.");

    // Open detail dialog for edge-mldsa65: edit policy, rotate, generate CSR, export with pqc_format, and delete.
    await user.click(
      await screen.findByRole("button", { name: "Manage key edge-mldsa65 of example.net" }),
    );
    const detailDlg = await screen.findByRole("dialog", {
      name: /Managed key edge-mldsa65/,
    });
    await within(detailDlg).findByText("Current public key (SPKI PEM)");

    // Update policy (rotate_on_renew).
    await user.click(
      within(detailDlg).getByLabelText(
        "Rotate key version automatically on renewal (rotate_on_renew)",
      ),
    );
    await user.click(within(detailDlg).getByRole("button", { name: "Save key policy" }));
    await screen.findByText("Settings for edge-mldsa65 saved.");

    // Rotate key version to ML-DSA-87.
    await user.click(within(detailDlg).getByRole("button", { name: "Rotate key version" }));
    const rotDlg = await screen.findByRole("dialog", { name: "Rotate edge-mldsa65" });
    await user.selectOptions(
      within(rotDlg).getByLabelText("Algorithm for new version"),
      "ml-dsa-87",
    );
    await paste(user, within(rotDlg).getByLabelText("Rotation reason"), "Upgrade to ML-DSA-87");
    await user.click(within(rotDlg).getByRole("button", { name: "Rotate key" }));
    await screen.findByText("Rotated edge-mldsa65 to v2.");

    // Generate PKCS#10 CSR.
    await user.click(within(detailDlg).getByRole("button", { name: "Generate PKCS#10 CSR" }));
    const csrDlg = await screen.findByRole("dialog", {
      name: "Generate PKCS#10 CSR (edge-mldsa65)",
    });
    await paste(user, within(csrDlg).getByLabelText("Common Name (CN)"), "edge.example.net");
    await paste(
      user,
      within(csrDlg).getByLabelText("Subject Alternative Names (SANs)"),
      "edge.example.net, *.edge.example.net",
    );
    await user.click(within(csrDlg).getByRole("button", { name: "Generate CSR" }));
    await within(csrDlg).findByText(/BEGIN CERTIFICATE REQUEST/);
    await user.click(within(csrDlg).getByRole("button", { name: "Done" }));

    // Export historical version v1 in default mode (no reauth, plaintext pkcs8_pem, pqc_format=both).
    await user.click(
      within(detailDlg).getByRole("button", { name: "Download private key version 1" }),
    );
    const expDlg = await screen.findByRole("dialog", {
      name: "Download private key edge-mldsa65 v1",
    });
    await user.selectOptions(within(expDlg).getByLabelText("PQC PKCS#8 encoding"), "both");
    await user.click(within(expDlg).getByRole("button", { name: "Download private key" }));
    await within(expDlg).findByText("Private key material");
    await user.click(within(expDlg).getByRole("button", { name: "I have saved it" }));

    // Delete the newly created unused key.
    await user.click(within(detailDlg).getByRole("button", { name: "Delete key" }));
    const delDlg = await screen.findByRole("dialog", { name: "Delete managed key" });
    await user.click(within(delDlg).getByRole("button", { name: "Delete key" }));
    await screen.findByText("Managed key edge-mldsa65 deleted.");

    // Import a PEM global key (Composite ML-DSA + ECDSA).
    await user.click(screen.getByRole("button", { name: "New managed key" }));
    const impDlg = await screen.findByRole("dialog", { name: "New managed key" });
    await user.click(
      within(impDlg).getByLabelText("Global key (cluster-wide administrator vault)"),
    );
    await user.click(
      within(impDlg).getByLabelText(
        "Import existing private key (PEM PKCS#8/PKCS#1/SEC1/PQC or BIND v1.3)",
      ),
    );
    await paste(user, within(impDlg).getByLabelText("Key ID"), "imported-comp");
    await user.selectOptions(
      within(impDlg).getByLabelText("Algorithm"),
      "mldsa65-ecdsa-p256-sha512",
    );
    await paste(
      user,
      within(impDlg).getByLabelText("Private key (PEM or BIND v1.3)"),
      sampleKeyPem,
    );
    await user.click(within(impDlg).getByRole("button", { name: "Import key" }));
    await screen.findByText("Managed key imported-comp created.");
  });

  it("enforces hardened reauth + passphrase policy on Managed Keys export and disables CSR for KEM keys", async () => {
    simulation.setPolicy({
      require_reauth_for_download: true,
      require_encrypted_export: true,
    });
    const { user } = await renderAs("admin", "/keys/managed");
    await screen.findByRole("heading", { level: 1, name: "Managed Keys" });

    // Open KEM key (vault-mlkem-768) -> Generate PKCS#10 CSR is disabled.
    await user.click(await screen.findByRole("button", { name: "Manage key vault-mlkem-768" }));
    const kemDlg = await screen.findByRole("dialog", { name: /Managed key vault-mlkem-768/ });
    const csrBtn = within(kemDlg).getByRole("button", { name: "Generate PKCS#10 CSR" });
    expect(csrBtn.hasAttribute("disabled")).toBe(true);

    // Clicking Download triggers reauth modal first because require_reauth_for_download is true.
    await user.click(
      within(kemDlg).getByRole("button", { name: "Download private key version 1" }),
    );
    const reauth = await screen.findByRole("dialog", { name: "Confirm your password" });
    await paste(user, within(reauth).getByLabelText("Current password"), simulatedPassword);
    await user.click(within(reauth).getByRole("button", { name: "Confirm password" }));

    const expDlg = await screen.findByRole("dialog", {
      name: "Download private key vault-mlkem-768 v1",
    });
    const formatSelect = within(expDlg).getByLabelText<HTMLSelectElement>("Export format");
    expect(formatSelect.value).toBe("pkcs8_encrypted_pem");
    await paste(
      user,
      within(expDlg).getByLabelText("Encryption passphrase"),
      "hardened-kem-passphrase",
    );
    await user.click(within(expDlg).getByRole("button", { name: "Download private key" }));
    await within(expDlg).findByText("Private key material");
    await user.click(within(expDlg).getByRole("button", { name: "I have saved it" }));
    await user.click(within(kemDlg).getByRole("button", { name: "Close" }));
  });

  it("hides Download private key for viewers without download_certificates permission", async () => {
    const { user } = await renderAs("viewer", "/keys/managed");
    await screen.findByRole("heading", { level: 1, name: "Managed Keys" });
    await user.click(
      await screen.findByRole("button", { name: "Manage key mx1-pqc of example.net" }),
    );
    const viewerDlg = await screen.findByRole("dialog", { name: /Managed key mx1-pqc/ });
    await within(viewerDlg).findByText("Current public key (SPKI PEM)");
    expect(within(viewerDlg).queryByRole("button", { name: /Download private key/i })).toBeNull();
    await user.click(within(viewerDlg).getByRole("button", { name: "Close" }));
  });

  it("shows manage and download actions for editors on non-default owner_record keys when dns01_enabled is true, and hides both when dns01_enabled is false or key_id is default", async () => {
    const origAll = api.allManagedKeys.bind(api);
    const origGet = api.getManagedKey.bind(api);
    const origZones = api.zones.bind(api);

    // Case 1: dns01_enabled === true, key_id !== "default", owner_record set -> BOTH manage & download visible.
    vi.spyOn(api, "allManagedKeys").mockImplementation(async (filter, pag, signal) => {
      const page = await origAll(filter, pag, signal);
      return {
        ...page,
        items: page.items.map((k) =>
          k.key_id === "mx1-pqc" || k.key_id === "default"
            ? { ...k, owner_record: untrusted("mx1.example.net") }
            : k,
        ),
      };
    });
    vi.spyOn(api, "getManagedKey").mockImplementation(async (zone, keyId, signal) => {
      const detail = await origGet(zone, keyId, signal);
      return keyId === "mx1-pqc" || keyId === "default"
        ? { ...detail, owner_record: untrusted("mx1.example.net") }
        : detail;
    });

    const { user: editorUser, unmount } = await renderAs("editor", "/keys/managed");
    await screen.findByRole("heading", { level: 1, name: "Managed Keys" });
    await editorUser.click(
      await screen.findByRole("button", { name: "Manage key mx1-pqc of example.net" }),
    );
    const editorDlg = await screen.findByRole("dialog", { name: /Managed key mx1-pqc/ });
    await within(editorDlg).findByRole("button", { name: "Download private key version 1" });
    await within(editorDlg).findByRole("button", { name: "Rotate key version" });
    await within(editorDlg).findByRole("button", { name: "Generate PKCS#10 CSR" });
    await within(editorDlg).findByRole("button", { name: "Delete key" });
    await within(editorDlg).findByRole("button", { name: "Save key policy" });
    await editorUser.click(within(editorDlg).getByRole("button", { name: "Close" }));

    // Case 2: key_id === "default" even with dns01_enabled === true -> BOTH manage & download hidden.
    await editorUser.click(
      await screen.findByRole("button", { name: "Manage key default of example.net" }),
    );
    const defaultDlg = await screen.findByRole("dialog", { name: /Managed key default/ });
    await within(defaultDlg).findByText("Current public key (SPKI PEM)");
    expect(within(defaultDlg).queryByRole("button", { name: /Download private key/i })).toBeNull();
    expect(within(defaultDlg).queryByRole("button", { name: "Rotate key version" })).toBeNull();
    expect(within(defaultDlg).queryByRole("button", { name: "Generate PKCS#10 CSR" })).toBeNull();
    expect(within(defaultDlg).queryByRole("button", { name: "Delete key" })).toBeNull();
    expect(within(defaultDlg).queryByRole("button", { name: "Save key policy" })).toBeNull();
    unmount();

    // Case 3: dns01_enabled === false -> BOTH manage & download hidden for mx1-pqc as well.
    vi.spyOn(api, "zones").mockImplementation(async (search, cursor, signal) => {
      const page = await origZones(search, cursor, signal);
      return {
        ...page,
        items: page.items.map((z) => ({ ...z, dns01_enabled: false })),
      };
    });

    const { user: editorNoDns01 } = await renderAs("editor", "/keys/managed");
    await screen.findByRole("heading", { level: 1, name: "Managed Keys" });
    await editorNoDns01.click(
      await screen.findByRole("button", { name: "Manage key mx1-pqc of example.net" }),
    );
    const noDns01Dlg = await screen.findByRole("dialog", { name: /Managed key mx1-pqc/ });
    await within(noDns01Dlg).findByText("Current public key (SPKI PEM)");
    expect(within(noDns01Dlg).queryByRole("button", { name: /Download private key/i })).toBeNull();
    expect(within(noDns01Dlg).queryByRole("button", { name: "Rotate key version" })).toBeNull();
    expect(within(noDns01Dlg).queryByRole("button", { name: "Generate PKCS#10 CSR" })).toBeNull();
    expect(within(noDns01Dlg).queryByRole("button", { name: "Delete key" })).toBeNull();
    expect(within(noDns01Dlg).queryByRole("button", { name: "Save key policy" })).toBeNull();
  });

  it("paginates ZoneCertificatesPage and ManagedKeysPage with PaginationBar and per_page=all", async () => {
    const origCerts = api.allZoneCertificates.bind(api);
    const certsSpy = vi
      .spyOn(api, "allZoneCertificates")
      .mockImplementation(async (filter, pag, signal) => {
        const base = await origCerts(filter, { perPage: "all" }, signal);
        const tpl = base.items[0];
        if (!tpl) return base;
        const synthetic = Array.from({ length: 28 }, (_, i) => ({
          ...tpl,
          cert_id: `cert-${String(i + 1)}`,
        }));
        if (typeof pag === "object" && pag?.perPage === "all") {
          return {
            ...base,
            items: synthetic,
            total_count: synthetic.length,
            page: 1,
            per_page: synthetic.length,
            total_pages: 1,
            truncated: false,
          };
        }
        const perPage =
          typeof pag === "object" && typeof pag?.perPage === "number" ? pag.perPage : 100;
        const page = typeof pag === "object" && pag?.page !== undefined ? pag.page : 1;
        const start = (page - 1) * perPage;
        return {
          ...base,
          items: synthetic.slice(start, start + perPage),
          total_count: synthetic.length,
          page,
          per_page: perPage,
          total_pages: Math.ceil(synthetic.length / perPage),
          truncated: false,
        };
      });

    const { user, unmount } = await renderAs("admin", "/keys/zone-certificates");
    await screen.findByText("Showing 1–28 of 28 zone certificates.");
    const certPerPage = screen.getByLabelText("Items per page");
    await user.selectOptions(certPerPage, "25");
    await screen.findByText("Showing 1–25 of 28 zone certificates.");
    expect(localStorage.getItem("udns.perPage.zoneCertificates")).toBe("25");
    await user.click(screen.getByRole("button", { name: "Next page" }));
    await screen.findByText("Showing 26–28 of 28 zone certificates.");
    await user.selectOptions(screen.getByLabelText("Items per page"), "all");
    await screen.findByText("Showing all 28 zone certificates.");
    expect(certsSpy).toHaveBeenCalledWith(expect.anything(), { perPage: "all" }, expect.anything());
    unmount();

    const origKeys = api.allManagedKeys.bind(api);
    const keysSpy = vi
      .spyOn(api, "allManagedKeys")
      .mockImplementation(async (filter, pag, signal) => {
        const base = await origKeys(filter, { perPage: "all" }, signal);
        const tpl = base.items[0];
        if (!tpl) return base;
        const synthetic = Array.from({ length: 27 }, (_, i) => ({
          ...tpl,
          key_id: `key-${String(i + 1)}`,
        }));
        if (typeof pag === "object" && pag?.perPage === "all") {
          return {
            items: synthetic,
            next_cursor: null,
            total_count: synthetic.length,
            page: 1,
            per_page: synthetic.length,
            total_pages: 1,
            truncated: false,
          };
        }
        const perPage =
          typeof pag === "object" && typeof pag?.perPage === "number" ? pag.perPage : 100;
        const page = typeof pag === "object" && pag?.page !== undefined ? pag.page : 1;
        const start = (page - 1) * perPage;
        return {
          items: synthetic.slice(start, start + perPage),
          next_cursor: null,
          total_count: synthetic.length,
          page,
          per_page: perPage,
          total_pages: Math.ceil(synthetic.length / perPage),
          truncated: false,
        };
      });

    const { user: keyUser } = await renderAs("admin", "/keys/managed");
    await screen.findByText("Showing 1–27 of 27 managed keys.");
    const keyPerPage = screen.getByLabelText("Items per page");
    await keyUser.selectOptions(keyPerPage, "25");
    await screen.findByText("Showing 1–25 of 27 managed keys.");
    expect(localStorage.getItem("udns.perPage.managedKeys")).toBe("25");
    await keyUser.click(screen.getByRole("button", { name: "Next page" }));
    await screen.findByText("Showing 26–27 of 27 managed keys.");
    await keyUser.selectOptions(screen.getByLabelText("Items per page"), "all");
    await screen.findByText("Showing all 27 managed keys.");
    expect(keysSpy).toHaveBeenCalledWith(expect.anything(), { perPage: "all" }, expect.anything());
  });

  it("allows global admin without primary zones to create a global key even if dialog opens while zones are still loading", async () => {
    let resolveZones!: (page: Page<Zone>) => void;
    vi.spyOn(api, "zones").mockImplementation(
      () =>
        new Promise<Page<Zone>>((resolve) => {
          resolveZones = resolve;
        }),
    );

    const { user } = await renderAs("admin", "/keys/managed");
    await screen.findByRole("heading", { level: 1, name: "Managed Keys" });

    // Open New managed key dialog while zonesRes is still pending.
    await user.click(await screen.findByRole("button", { name: "New managed key" }));
    const dlg = await screen.findByRole("dialog", { name: "New managed key" });

    // Resolve zones with an empty list (no primary zones).
    resolveZones({ items: [], next_cursor: null });
    await paste(user, within(dlg).getByLabelText("Key ID"), "global-no-zones");
    await user.click(within(dlg).getByRole("button", { name: "Generate key" }));
    await screen.findByText("Managed key global-no-zones created.");
  });

  it("disables Generate PKCS#10 CSR for Brainpool keys in ManagedKeyDetailDialog", async () => {
    const { user } = await renderAs("admin", "/keys/managed");
    await screen.findByRole("heading", { level: 1, name: "Managed Keys" });

    await user.click(await screen.findByRole("button", { name: "New managed key" }));
    const createDlg = await screen.findByRole("dialog", { name: "New managed key" });
    await user.selectOptions(await within(createDlg).findByLabelText("Zone"), "example.net");
    await paste(user, within(createDlg).getByLabelText("Key ID"), "bp-test");
    await user.selectOptions(within(createDlg).getByLabelText("Algorithm"), "brainpoolp256r1");
    await user.click(within(createDlg).getByRole("button", { name: "Generate key" }));
    await screen.findByText("Managed key bp-test created.");

    await user.click(
      await screen.findByRole("button", { name: "Manage key bp-test of example.net" }),
    );
    const detailDlg = await screen.findByRole("dialog", { name: /Managed key bp-test/ });
    const csrBtn = await within(detailDlg).findByRole("button", { name: "Generate PKCS#10 CSR" });
    expect(csrBtn.hasAttribute("disabled")).toBe(true);
  });
});

describe("F23 PermissionsMatrix, TenantPage quota, and AccountPage certificate token scope", () => {
  it("supports manage_certificates and download_certificates in PermissionsMatrix (including viewer download_certificates)", async () => {
    const { user } = await renderAs("admin", "/users/viewer");
    await screen.findByRole("heading", { level: 1, name: "Account viewer" });
    await user.click(await screen.findByRole("button", { name: "Configure example.net" }));
    const panel = await screen.findByRole("region", { name: "Configure example.net" });

    // Viewer can enable download_certificates while manage_certificates remains disabled.
    const downloadBox = within(panel).getByLabelText<HTMLInputElement>("Download certificates");
    const manageBox = within(panel).getByLabelText<HTMLInputElement>("Manage certificates");
    expect(downloadBox.disabled).toBe(false);
    expect(manageBox.disabled).toBe(true);

    await user.click(downloadBox);
    expect(downloadBox.checked).toBe(true);
    await user.click(within(panel).getByRole("button", { name: "Save permissions" }));
    await screen.findByText(/Granular permissions for viewer in example\.net saved\./);
    await waitFor(() => {
      expect(screen.getByText("1 enabled")).toBeDefined();
    });

    // For editor/zone_admin, enabling manage_certificates checks and locks download_certificates.
    await user.click(await screen.findByRole("button", { name: "Configure example.net" }));
    const panel2 = await screen.findByRole("region", { name: "Configure example.net" });
    await user.selectOptions(within(panel2).getByLabelText("Base role"), "editor");
    const manageBox2 = within(panel2).getByLabelText<HTMLInputElement>("Manage certificates");
    const downloadBox2 = within(panel2).getByLabelText<HTMLInputElement>("Download certificates");
    expect(manageBox2.disabled).toBe(false);
    expect(downloadBox2.disabled).toBe(false);
    await user.click(manageBox2);
    expect(manageBox2.checked).toBe(true);
    expect(downloadBox2.checked).toBe(true);
    expect(downloadBox2.disabled).toBe(true);
    await user.click(manageBox2);
    expect(manageBox2.checked).toBe(false);
    expect(downloadBox2.disabled).toBe(false);
  });

  it("displays and saves max_zone_certificates quota on TenantPage", async () => {
    const { user } = await renderAs("admin", "/tenants/acme");
    await screen.findByRole("heading", { level: 1, name: "Tenant acme" });
    const quotaInput = await screen.findByLabelText<HTMLInputElement>("Max zone certificates");
    await paste(user, quotaInput, "25");
    await user.click(screen.getByRole("button", { name: "Save tenant settings" }));
    await screen.findByText(/Tenant .*acme.* saved\./);
  });

  it("creates an API token with opt-in download_zone_certificates scope and certificate allowlist", async () => {
    const { user } = await renderAs("admin", "/account");
    await screen.findByRole("heading", { level: 1, name: "Your account" });
    await user.click(screen.getByRole("button", { name: "New token" }));
    const dlg = await screen.findByRole("dialog", { name: "New API token" });

    await paste(user, within(dlg).getByLabelText("Name"), "cert-puller");
    await user.click(within(dlg).getByLabelText("All of yours"));
    await user.click(
      within(dlg).getByLabelText("Download zone certificates (download_zone_certificates)"),
    );
    await paste(
      user,
      within(dlg).getByLabelText("Allowed certificates (optional)"),
      "default, mx1",
    );
    await user.click(within(dlg).getByRole("button", { name: "Create token" }));
    const created = await screen.findByRole("dialog", { name: "Token cert-puller created" });
    await user.click(within(created).getByRole("button", { name: "I have copied it" }));
    await screen.findByText("Download zone certificates");
  });
});
