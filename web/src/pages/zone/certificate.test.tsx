import { screen, waitFor, within } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import {
  isReverseZoneName,
  lookupAlgorithm,
  supportsPqcEncodingFormat,
} from "../../api/algorithms";
import { problemMessage } from "../../api/problem";
import { simulation } from "../../mock/server";
import { simulatedPassword, syntheticPem } from "../../mock/state";
import { seriousViolations } from "../../test/axe";
import { paste, renderAs } from "../../test/render";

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
});
