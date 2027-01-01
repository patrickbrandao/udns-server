import { screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  isReverseZoneName,
  lookupAlgorithm,
  supportsPqcEncodingFormat,
} from "../../api/algorithms";
import { api, ApiError } from "../../api/client";
import { problemMessage } from "../../api/problem";
import { simulation } from "../../mock/server";
import { simulatedPassword, syntheticPem } from "../../mock/state";
import { seriousViolations } from "../../test/axe";
import { paste, renderAs } from "../../test/render";
import { untrusted } from "../../untrusted";

const sampleCertPem = syntheticPem(["CERTIFICATE"], "MIIBF23ManualCertificatePayload==");
const sampleKeyPem = syntheticPem(["PRIVATE", "KEY"], "MIIBF23ManualPrivateKeyPayload==");

function stubDownloads() {
  const created: string[] = [];
  const createObjectURL = vi.fn(() => {
    const u = `blob:f23-${String(created.length + 1)}`;
    created.push(u);
    return u;
  });
  const revokeObjectURL = vi.fn();
  Object.defineProperty(URL, "createObjectURL", { value: createObjectURL, configurable: true });
  Object.defineProperty(URL, "revokeObjectURL", { value: revokeObjectURL, configurable: true });
  const clickSpy = vi
    .spyOn(HTMLAnchorElement.prototype, "click")
    .mockImplementation(() => undefined);
  return { createObjectURL, revokeObjectURL, clickSpy };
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

describe("F23 problem messages and algorithm catalog", () => {
  it("provides friendly English messages for all 7 F23 RFC 9457 problem codes", () => {
    const codes = [
      "zone_certificate_ineligible",
      "zone_certificate_disabled",
      "key_in_use",
      "caa_blocked",
      "delegation_not_ready",
      "cluster_quorum_not_met",
      "acme_operation_not_supported",
    ];
    for (const code of codes) {
      const msg = problemMessage(code);
      expect(msg).toBeDefined();
      expect((msg ?? "").length).toBeGreaterThan(15);
    }
  });

  it("identifies PQC encoding support, reverse zones, and algorithm metadata", () => {
    expect(supportsPqcEncodingFormat("ml-dsa-65")).toBe(true);
    expect(supportsPqcEncodingFormat("ml-kem-768")).toBe(true);
    expect(supportsPqcEncodingFormat("slh-dsa-sha2-128s")).toBe(false);
    expect(supportsPqcEncodingFormat("ecdsa-p256")).toBe(false);
    expect(lookupAlgorithm("mldsa65-ecdsa-p256-sha512")?.family).toBe("Composite ML-DSA");
    expect(lookupAlgorithm("xwing")?.can_sign).toBe(false);
    expect(lookupAlgorithm("brainpoolp256r1")?.can_sign).toBe(false);
    expect(lookupAlgorithm("brainpoolp384r1")?.can_sign).toBe(false);
    expect(lookupAlgorithm("brainpoolp512r1")?.can_sign).toBe(false);
    expect(lookupAlgorithm("ed448")?.key_bits).toBe(448);
    expect(lookupAlgorithm("rsa-4096")?.family).toBe("RSA");
    expect(lookupAlgorithm("rsa")?.algorithm).toBe("rsa-4096");
    expect(isReverseZoneName("2.0.192.in-addr.arpa")).toBe(true);
    expect(isReverseZoneName("8.b.d.0.1.0.0.2.ip6.arpa")).toBe(true);
    expect(isReverseZoneName("example.net")).toBe(false);
  });
});

describe("F23 NewZonePage automatic wildcard certificate checkbox", () => {
  it("pre-checks auto_certificate when zone_certificates_default_enabled is true and creates zone cert", async () => {
    simulation.setPolicy({
      zone_certificates_enabled: true,
      zone_certificates_default_enabled: true,
    });
    const { container, user } = await renderAs("admin", "/zones/new");
    await screen.findByRole("heading", { level: 1, name: "New zone" });

    const autoCert = screen.getByLabelText<HTMLInputElement>(
      "Enable automatic wildcard certificate (zone + *.zone)",
    );
    expect(autoCert.checked).toBe(true);
    expect(await seriousViolations(container)).toEqual([]);

    await paste(user, screen.getByLabelText("Zone name"), "autotls.example");
    await paste(user, screen.getByLabelText("Name servers"), "ns1.autotls.example");
    await paste(user, screen.getByLabelText("Contact"), "hostmaster@autotls.example");
    await user.click(screen.getByRole("button", { name: "Create zone" }));

    await screen.findByRole("heading", { level: 1, name: "autotls.example Records" });
    await user.click(screen.getByRole("link", { name: "Certificate" }));
    await screen.findByRole("heading", { level: 1, name: "autotls.example Certificate" });
    await screen.findByLabelText("Certificate");
    expect(screen.getAllByText(/autotls\.example/).length).toBeGreaterThan(0);
  });

  it("hides auto_certificate checkbox when zone_certificates_enabled is false", async () => {
    simulation.setPolicy({ zone_certificates_enabled: false });
    await renderAs("admin", "/zones/new");
    await screen.findByRole("heading", { level: 1, name: "New zone" });
    expect(
      screen.queryByLabelText("Enable automatic wildcard certificate (zone + *.zone)"),
    ).toBeNull();
  });
});

describe("F23 RecordsPage per-record certificate toggle and status badge", () => {
  it("shows certificate status badge linking to Certificate tab and allows toggling Dedicated TLS certificate", async () => {
    const { user } = await renderAs("editor", "/zones/example.net");
    await screen.findByRole("heading", { level: 1, name: "example.net Records" });

    // Seeded mx1.example.net record has an active dedicated ML-DSA-65 certificate badge.
    const certLink = await screen.findByRole("link", {
      name: /certificate for mx1\.example\.net/i,
    });
    expect(certLink.getAttribute("href")).toContain("/zones/example.net/certificate?cert=");

    // Create a new A record with Dedicated TLS certificate toggled on.
    await user.click(screen.getByRole("button", { name: "Add record set" }));
    const dlg = await screen.findByRole("dialog", { name: "New record set" });
    await paste(user, within(dlg).getByLabelText("Name"), "edge-tls");
    await paste(user, within(dlg).getByLabelText("TTL"), "300");
    await paste(user, within(dlg).getByLabelText("IPv4 address"), "192.0.2.88");
    const dedicated = within(dlg).getByLabelText<HTMLInputElement>("Dedicated TLS certificate");
    expect(dedicated.checked).toBe(false);
    await user.click(dedicated);
    expect(dedicated.checked).toBe(true);
    await user.click(within(dlg).getByRole("button", { name: "Add to pending changes" }));
    await user.click(await screen.findByRole("button", { name: "Save changes" }));
    await screen.findByText("1 change saved.");

    // Badge for edge-tls.example.net appears after save and links to the Certificate tab.
    await screen.findByRole("link", { name: /certificate for edge-tls\.example\.net/i });
  });
});

describe("F23 Zone CertificatePage", () => {
  it("renders status, SHA-256 hashes, snippets, public & plaintext private downloads without reauth under default policy, and zero axe violations", async () => {
    const { createObjectURL } = stubDownloads();
    const { container, user } = await renderAs("admin", "/zones/example.net/certificate");
    await screen.findByRole("heading", { level: 1, name: "example.net Certificate" });
    await screen.findByText("Downloads & SHA-256 hashes");
    await screen.findByText("Automation snippets");
    expect(await seriousViolations(container)).toEqual([]);

    // Public file download (cert.pem) + private key & bundle download without password modal!
    await user.click(screen.getByRole("button", { name: "Download cert.pem" }));
    await user.click(screen.getByRole("button", { name: "Download privkey.pem" }));
    await user.click(screen.getByRole("button", { name: "Download bundle JSON" }));

    expect(screen.queryByRole("dialog", { name: "Confirm your password" })).toBeNull();
    await waitFor(() => {
      expect(createObjectURL.mock.calls.length).toBeGreaterThanOrEqual(3);
    });

    // Voluntary passphrase encryption option in default mode.
    await user.click(screen.getByLabelText("Encrypt private key with passphrase (optional)"));
    await paste(user, screen.getByLabelText("Export passphrase"), "optional-passphrase-1234");
    await user.click(screen.getByRole("button", { name: "Download privkey.pem" }));
    await screen.findByText(/Downloaded .*privkey\.pem/);
  });

  it("enforces reauth modal and mandatory passphrase under hardened key policy", async () => {
    simulation.setPolicy({
      require_reauth_for_download: true,
      require_encrypted_export: true,
    });
    stubDownloads();
    const { user } = await renderAs("admin", "/zones/example.net/certificate");
    await screen.findByRole("heading", { level: 1, name: "example.net Certificate" });
    const passInput = await screen.findByLabelText("Export passphrase (required by server policy)");

    // Without valid passphrase, shows validation error.
    await paste(user, passInput, "short");
    await user.click(screen.getByRole("button", { name: "Download privkey.pem" }));
    await screen.findByText(/at least 12 characters/i);

    await paste(user, passInput, "hardened-passphrase-2026");
    await user.click(screen.getByRole("button", { name: "Download privkey.pem" }));

    // Reauth modal opens because require_reauth_for_download is true.
    const reauth = await screen.findByRole("dialog", { name: "Confirm your password" });
    await paste(user, within(reauth).getByLabelText("Current password"), "wrong-pass");
    await user.click(within(reauth).getByRole("button", { name: "Confirm password" }));
    await within(reauth).findByText("The current password is wrong.");

    await paste(user, within(reauth).getByLabelText("Current password"), simulatedPassword);
    await user.click(within(reauth).getByRole("button", { name: "Confirm password" }));

    await screen.findByText(/Downloaded .*privkey\.pem/);
  });

  it("switches to per-record PQC cert, creates a new record cert, configures, renews, revokes, uploads manual, inspects history, and deletes", async () => {
    stubDownloads();
    const { user } = await renderAs("admin", "/zones/example.net/certificate");
    await screen.findByRole("heading", { level: 1, name: "example.net Certificate" });

    // Select seeded ML-DSA-65 per-record cert (cert_id "mx1") -> PQC PKCS#8 format selector appears.
    const selector = await screen.findByLabelText("Certificate");
    await user.selectOptions(selector, "mx1");
    const pqcSelect = await screen.findByLabelText("PQC PKCS#8 format");
    await user.selectOptions(pqcSelect, "expanded");
    await user.click(screen.getByRole("button", { name: "Download privkey.pem" }));
    await screen.findByText(/Downloaded .*privkey\.pem/);

    // Switch back to default wildcard cert and test config save + manual renew.
    await user.selectOptions(screen.getByLabelText("Certificate"), "default");
    await user.click(screen.getByRole("button", { name: "Save certificate settings" }));
    await screen.findByText(/Certificate configuration saved/);

    await user.click(screen.getByRole("button", { name: "Check / Renew now" }));
    await screen.findByText("Certificate check / renewal triggered.");

    // Inspect historical version and download its archived private key.
    await user.click(screen.getByRole("button", { name: "Inspect version 1" }));
    const histDlg = await screen.findByRole("dialog", { name: "Certificate version v1" });
    await user.click(
      within(histDlg).getByRole("button", { name: "Download bound privkey.pem (v1)" }),
    );
    await screen.findByText("Downloaded privkey-v1.pem.");
    await user.click(within(histDlg).getByRole("button", { name: "Close" }));

    // Upload manual certificate with allow_expired.
    await user.click(screen.getByRole("button", { name: "Upload manual certificate" }));
    const uploadDlg = await screen.findByRole("dialog", { name: "Upload manual certificate" });
    await paste(user, within(uploadDlg).getByLabelText("Certificate chain (PEM)"), sampleCertPem);
    await paste(user, within(uploadDlg).getByLabelText("Private key (optional PEM)"), sampleKeyPem);
    await user.click(
      within(uploadDlg).getByLabelText("Allow expired certificate (historical archival)"),
    );
    await user.click(within(uploadDlg).getByRole("button", { name: "Upload certificate" }));
    await screen.findByText("Manual certificate uploaded and activated.");

    // Create new record certificate, revoke it, and then delete it.
    await user.click(screen.getByRole("button", { name: "New record certificate" }));
    const newDlg = await screen.findByRole("dialog", { name: "New record certificate" });
    await paste(user, within(newDlg).getByLabelText("Record name"), "www");
    await user.click(within(newDlg).getByRole("button", { name: "Create certificate" }));
    await screen.findByText(/Record certificate .* created\./);

    await user.click(await screen.findByRole("button", { name: "Revoke" }));
    const revDlg = await screen.findByRole("dialog", { name: "Revoke certificate" });
    await user.selectOptions(
      within(revDlg).getByLabelText("RFC 5280 revocation reason"),
      "superseded",
    );
    await user.click(within(revDlg).getByLabelText("Reissue replacement certificate immediately"));
    await user.click(within(revDlg).getByRole("button", { name: "Revoke certificate" }));
    await screen.findByText("Certificate revoked.");

    await user.click(screen.getByRole("button", { name: "Delete certificate" }));
    const delDlg = await screen.findByRole("dialog", { name: "Delete certificate" });
    await user.click(within(delDlg).getByRole("button", { name: "Delete certificate" }));
    await screen.findByText(/Certificate .* deleted\./);
  });

  it("shows unavailable notice for reverse zones", async () => {
    await renderAs("admin", "/zones/2.0.192.in-addr.arpa/certificate");
    await screen.findByText("Certificates are unavailable for this zone");
  });

  it("auto-selects first visible record certificate when default cert returns 403 (record_rules)", async () => {
    const origList = api.listZoneCertificates.bind(api);
    vi.spyOn(api, "zoneCertificate").mockRejectedValue(
      new ApiError({
        type: "urn:udns:problem:forbidden",
        title: untrusted("Forbidden"),
        status: 403,
        code: "forbidden",
        detail: untrusted("Restricted by record rules."),
      }),
    );
    vi.spyOn(api, "listZoneCertificates").mockImplementation(async (zone, pagination, signal) => {
      const page = await origList(zone, pagination, signal);
      return { ...page, items: page.items.filter((c) => c.cert_id !== "default") };
    });

    await renderAs("editor", "/zones/example.net/certificate");
    await screen.findByRole("heading", { level: 1, name: "example.net Certificate" });
    await screen.findByRole("heading", { level: 2, name: /Record certificate/i });
    expect(screen.getAllByText(/mx1\.example\.net/).length).toBeGreaterThan(0);
    // Default wildcard option is hidden once default returned 403.
    const selector = screen.getByLabelText<HTMLSelectElement>("Certificate");
    expect([...selector.options].some((o) => o.value === "default")).toBe(false);
  });

  it("shows restricted-scope notice and New record certificate button when default returns 403 and no record certs exist yet", async () => {
    vi.spyOn(api, "zoneCertificate").mockRejectedValue(
      new ApiError({
        type: "urn:udns:problem:forbidden",
        title: untrusted("Forbidden"),
        status: 403,
        code: "forbidden",
        detail: untrusted("Restricted by record rules."),
      }),
    );
    vi.spyOn(api, "listZoneCertificates").mockResolvedValue({ items: [], next_cursor: null });

    const { user } = await renderAs("editor", "/zones/example.net/certificate");
    await screen.findByText("Restricted certificate scope (record rules)");
    const newBtn = screen.getByRole("button", { name: "New record certificate" });
    await user.click(newBtn);
    await screen.findByRole("dialog", { name: "New record certificate" });
  });

  it("loads global managed keys for admins, preserves key_is_global in config and manual upload, and excludes Brainpool from signing algorithms", async () => {
    const origGetCert = api.zoneCertificate.bind(api);
    vi.spyOn(api, "zoneCertificate").mockImplementation(async (zone, signal) => {
      const base = await origGetCert(zone, signal);
      return {
        ...base,
        key_id: untrusted("corp-global-key"),
        key_is_global: true,
      };
    });
    const configSpy = vi.spyOn(api, "configureZoneCertificate");
    const uploadSpy = vi.spyOn(api, "uploadZoneCertificate");

    const { user } = await renderAs("admin", "/zones/example.net/certificate");
    await screen.findByText("Downloads & SHA-256 hashes");

    // Global key option appears selected with (global) label and Brainpool is excluded from signing algorithms.
    const keySelect = screen.getByLabelText<HTMLSelectElement>("Bound managed key");
    expect(keySelect.value).toBe("global:corp-global-key");
    await waitFor(() => {
      expect([...keySelect.options].some((o) => o.value === "global:vault-mlkem-768")).toBe(true);
    });
    const algSelect = screen.getByLabelText<HTMLSelectElement>("Key algorithm");
    expect([...algSelect.options].some((o) => o.value.startsWith("brainpool"))).toBe(false);

    // Save configuration -> preserves key_id + key_is_global: true.
    await user.click(screen.getByRole("button", { name: "Save certificate settings" }));
    await screen.findByText(/Certificate configuration saved/);
    expect(configSpy).toHaveBeenCalledWith(
      expect.anything(),
      "default",
      expect.objectContaining({ key_id: "corp-global-key", key_is_global: true }),
      expect.anything(),
    );

    // Upload manual certificate -> also preserves key_is_global: true.
    await user.click(screen.getByRole("button", { name: "Upload manual certificate" }));
    const uploadDlg = await screen.findByRole("dialog", { name: "Upload manual certificate" });
    const targetKeySelect = within(uploadDlg).getByLabelText<HTMLSelectElement>(
      "Target managed key (optional)",
    );
    expect(targetKeySelect.value).toBe("global:corp-global-key");
    await paste(user, within(uploadDlg).getByLabelText("Certificate chain (PEM)"), sampleCertPem);
    await user.click(within(uploadDlg).getByRole("button", { name: "Upload certificate" }));
    await screen.findByText("Manual certificate uploaded and activated.");
    expect(uploadSpy).toHaveBeenCalledWith(
      expect.anything(),
      "default",
      expect.objectContaining({ key_id: "corp-global-key", key_is_global: true }),
      expect.anything(),
    );
  });

  it("uses POSIX single-quoting and canonical cert.cert_id in automation snippets", async () => {
    const origGet = api.getZoneCertificate.bind(api);
    vi.spyOn(api, "getZoneCertificate").mockImplementation(async (zone, _certId, signal) => {
      return origGet(zone, "mx1", signal);
    });

    await renderAs("admin", "/zones/example.net/certificate?cert=MX1-alias");
    await screen.findByText("Automation snippets");
    const preBlocks = document.querySelectorAll("pre.pem-box");
    const combined = [...preBlocks].map((el) => el.textContent).join("\n");
    expect(combined).toContain("--zone 'example.net'");
    expect(combined).toContain("--cert 'mx1'");
    expect(combined).toContain("--out '/etc/ssl/udns/example.net'");
    expect(combined).toContain("/certificates/mx1/files/fullchain.pem'");
    expect(combined).not.toContain("MX1-alias");
  });

  it("surfaces unexpected 500 errors from history/keys/records certs instead of swallowing them", async () => {
    const serverErr = new ApiError({
      type: "urn:udns:problem:internal",
      title: untrusted("Internal Server Error"),
      status: 500,
      code: "internal",
      detail: untrusted("Backend storage unavailable."),
    });
    vi.spyOn(api, "zoneCertificateHistory").mockRejectedValue(serverErr);
    vi.spyOn(api, "listZoneManagedKeys").mockRejectedValue(serverErr);

    await renderAs("admin", "/zones/example.net/certificate");
    await screen.findByText("Could not load managed keys");
    await screen.findByText(/Could not load certificate history/i);
  });

  it("hides self-service certificate actions when editor lacks access to @default view", async () => {
    const origZone = api.zone.bind(api);
    vi.spyOn(api, "zone").mockImplementation(async (name, signal) => {
      const z = await origZone(name, signal);
      return { ...z, default_view_role: null };
    });

    await renderAs("editor", "/zones/example.net/certificate?cert=mx1");
    await screen.findByText("Downloads & SHA-256 hashes");
    expect(screen.queryByRole("button", { name: "New record certificate" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Check / Renew now" })).toBeNull();
  });

  it("clears downloadPassphrase when canceling ReauthDialog and supports voluntary encryption + pqc_format in CertVersionDialog", async () => {
    simulation.setPolicy({
      require_reauth_for_download: true,
      require_encrypted_export: false,
    });
    stubDownloads();
    const versionSpy = vi.spyOn(api, "zoneCertificateVersion");

    const { user } = await renderAs("admin", "/zones/example.net/certificate?cert=mx1");
    await screen.findByText("Downloads & SHA-256 hashes");

    // Enter voluntary passphrase, trigger ReauthDialog, then cancel -> passphrase must be cleared.
    await user.click(screen.getByLabelText("Encrypt private key with passphrase (optional)"));
    const passInput = screen.getByLabelText<HTMLInputElement>("Export passphrase");
    await paste(user, passInput, "ephemeral-secret-pass");
    await user.click(screen.getByRole("button", { name: "Download privkey.pem" }));
    const reauth = await screen.findByRole("dialog", { name: "Confirm your password" });
    await user.click(within(reauth).getByRole("button", { name: "Cancel" }));
    expect(passInput.value).toBe("");

    // Open CertVersionDialog for PQC cert mx1 v1 -> offers voluntary encryption + pqc_format selector.
    await user.click(screen.getByRole("button", { name: "Inspect version 1" }));
    const histDlg = await screen.findByRole("dialog", { name: "Certificate version v1" });
    const pqcSelect = await within(histDlg).findByLabelText("PQC PKCS#8 format");
    await user.selectOptions(pqcSelect, "both");
    await user.click(
      within(histDlg).getByLabelText("Encrypt private key with passphrase (optional)"),
    );
    await paste(
      user,
      within(histDlg).getByLabelText("Export passphrase"),
      "historical-pqc-passphrase",
    );
    await user.click(
      within(histDlg).getByRole("button", { name: "Download bound privkey.pem (v1)" }),
    );
    const histReauth = await screen.findByRole("dialog", { name: "Confirm your password" });
    await paste(user, within(histReauth).getByLabelText("Current password"), simulatedPassword);
    await user.click(within(histReauth).getByRole("button", { name: "Confirm password" }));
    await screen.findByText("Downloaded privkey-v1.pem.");
    expect(versionSpy).toHaveBeenCalledWith(
      expect.anything(),
      "mx1",
      1,
      expect.objectContaining({
        includePrivate: true,
        encrypted: true,
        passphrase: "historical-pqc-passphrase",
        pqcFormat: "both",
      }),
    );
  });

  it("omits certificate_key_id and certificate_profile in RecordDialog when autoCertificate is unchecked", async () => {
    const saveBatchSpy = vi.spyOn(api, "saveBatch");
    const { user } = await renderAs("editor", "/zones/example.net");
    await screen.findByRole("heading", { level: 1, name: "example.net Records" });

    await user.click(await screen.findByRole("button", { name: "Add record set" }));
    const dlg = await screen.findByRole("dialog", { name: "New record set" });
    await paste(user, within(dlg).getByLabelText("Name"), "nocert-host");
    await paste(user, within(dlg).getByLabelText("TTL"), "300");
    await paste(user, within(dlg).getByLabelText("IPv4 address"), "192.0.2.99");

    const dedicated = within(dlg).getByLabelText<HTMLInputElement>("Dedicated TLS certificate");
    await user.click(dedicated);
    await paste(user, within(dlg).getByLabelText("Certificate key ID (optional)"), "custom-key");
    await paste(
      user,
      within(dlg).getByLabelText("Certificate ACME profile (optional)"),
      "letsencrypt",
    );
    // Now uncheck Dedicated TLS certificate before adding to pending changes.
    await user.click(dedicated);
    expect(dedicated.checked).toBe(false);

    await user.click(within(dlg).getByRole("button", { name: "Add to pending changes" }));
    await user.click(await screen.findByRole("button", { name: "Save changes" }));
    await screen.findByText("1 change saved.");

    expect(saveBatchSpy).toHaveBeenCalled();
    const sentChanges = saveBatchSpy.mock.calls[0]?.[1];
    expect(sentChanges).toBeDefined();
    const first = sentChanges?.[0] as Record<string, unknown> | undefined;
    expect(first?.certificate_key_id).toBeUndefined();
    expect(first?.certificate_profile).toBeUndefined();
  });

  it("paginates certificate version history with PaginationBar including per_page=all", async () => {
    const origHistory = api.zoneCertificateHistory.bind(api);
    const historySpy = vi
      .spyOn(api, "zoneCertificateHistory")
      .mockImplementation(async (zone, certId, pagination, signal) => {
        const base = await origHistory(zone, certId, { perPage: "all" }, signal);
        const template = base.items[0];
        if (!template) return base;
        const synthetic = Array.from({ length: 30 }, (_, idx) => ({
          ...template,
          version: 30 - idx,
        }));
        if (typeof pagination === "object" && pagination?.perPage === "all") {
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
          typeof pagination === "object" && typeof pagination?.perPage === "number"
            ? pagination.perPage
            : 50;
        const page =
          typeof pagination === "object" && pagination?.page !== undefined ? pagination.page : 1;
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

    const { user } = await renderAs("admin", "/zones/example.net/certificate");
    await screen.findByText("Showing 1–30 of 30 certificate versions.");

    const perPageSelect = screen.getByLabelText("Items per page");
    await user.selectOptions(perPageSelect, "25");
    await screen.findByText("Showing 1–25 of 30 certificate versions.");
    expect(localStorage.getItem("udns.perPage.certificateHistory")).toBe("25");

    await user.click(screen.getByRole("button", { name: "Next page" }));
    await screen.findByText("Showing 26–30 of 30 certificate versions.");
    expect(historySpy).toHaveBeenCalledWith(
      expect.anything(),
      "default",
      { page: 2, perPage: 25 },
      expect.anything(),
    );

    await user.selectOptions(screen.getByLabelText("Items per page"), "all");
    await screen.findByText("Showing all 30 certificate versions.");
    expect(localStorage.getItem("udns.perPage.certificateHistory")).toBe("all");
    expect(historySpy).toHaveBeenCalledWith(
      expect.anything(),
      "default",
      { perPage: "all" },
      expect.anything(),
    );
  });

  it("shows existing certificates and history in read-only mode when zone.disabled is true", async () => {
    const origZone = api.zone.bind(api);
    vi.spyOn(api, "zone").mockImplementation(async (name, signal) => {
      const z = await origZone(name, signal);
      return { ...z, disabled: true };
    });

    const { container, user } = await renderAs("admin", "/zones/example.net/certificate");
    await screen.findByText("Zone is disabled");
    await screen.findByText("Downloads & SHA-256 hashes");
    await screen.findByRole("button", { name: "Download privkey.pem" });
    await screen.findByRole("button", { name: "Inspect version 1" });

    // Mutation controls must be hidden while disabled.
    expect(screen.queryByRole("button", { name: "New record certificate" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Check / Renew now" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Upload manual certificate" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Revoke" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Delete certificate" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Save certificate settings" })).toBeNull();
    expect(await seriousViolations(container)).toEqual([]);

    // Historical version inspection still works read-only.
    await user.click(screen.getByRole("button", { name: "Inspect version 1" }));
    const histDlg = await screen.findByRole("dialog", { name: "Certificate version v1" });
    await within(histDlg).findByRole("button", { name: "Download bound privkey.pem (v1)" });
    await user.click(within(histDlg).getByRole("button", { name: "Close" }));
  });
});
