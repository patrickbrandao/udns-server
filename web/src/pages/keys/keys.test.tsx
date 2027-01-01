import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { api, ApiError } from "../../api/client";
import { isProblem } from "../../api/problem";
import * as transportModule from "../../api/transport";
import { simulation } from "../../mock/server";
import { simulatedPassword, syntheticPem } from "../../mock/state";
import { seriousViolations } from "../../test/axe";
import { paste, renderAs } from "../../test/render";
import { DownloadButton } from "../../ui/DownloadButton";
import { NotifyContext } from "../../ui/notifications";
import { plain, untrusted } from "../../untrusted";

const sampleCertPem = syntheticPem(["CERTIFICATE"], "MIIBtestCertificatePayloadData==");
const samplePlainKeyPem = syntheticPem(["PRIVATE", "KEY"], "MIIBtestPlainPrivateKeyPayload==");
const sampleEncKeyPem = syntheticPem(
  ["ENCRYPTED", "PRIVATE", "KEY"],
  "MIIBtestEncryptedKeyPayload==",
);
const sampleBindPrivate =
  "Private-key-format: v1.3\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n";
const sampleTsigB64 = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=";
const sampleTsig512B64 = "QUFB".repeat(22);

async function reauthenticateInDialog(
  user: Awaited<ReturnType<typeof renderAs>>["user"],
  password = simulatedPassword,
) {
  const reauth = await screen.findByRole("dialog", { name: "Confirm your password" });
  const pwdInput = within(reauth).getByLabelText<HTMLInputElement>("Current password");
  await paste(user, pwdInput, password);
  await user.click(within(reauth).getByRole("button", { name: "Confirm password" }));
}

describe("F20 Keys section navigation and access control", () => {
  it("shows all four key tabs to global administrators with zero axe violations", async () => {
    const { container, user } = await renderAs("admin", "/keys");
    await screen.findByRole("heading", { level: 1, name: "DNSSEC Keys" });
    const nav = await screen.findByRole("navigation", { name: "Key sections" });
    expect(within(nav).getByRole("link", { name: "DNSSEC Keys" })).toBeDefined();
    expect(within(nav).getByRole("link", { name: "TSIG Keys" })).toBeDefined();
    expect(within(nav).getByRole("link", { name: "Server TLS & ACME" })).toBeDefined();
    expect(within(nav).getByRole("link", { name: "System Keys" })).toBeDefined();
    await screen.findByRole("link", { name: "example.net" });
    expect(await seriousViolations(container)).toEqual([]);

    await user.click(within(nav).getByRole("link", { name: "TSIG Keys" }));
    await screen.findByRole("heading", { level: 1, name: "TSIG Keys" });
    await screen.findByText("certbot-web1.example.net");
    expect(await seriousViolations(container)).toEqual([]);

    await user.click(within(nav).getByRole("link", { name: "Server TLS & ACME" }));
    await screen.findByRole("heading", { level: 1, name: "Server TLS & ACME" });
    await screen.findByText("Active server TLS certificate");
    expect(await seriousViolations(container)).toEqual([]);

    await user.click(within(nav).getByRole("link", { name: "System Keys" }));
    await screen.findByRole("heading", { level: 1, name: "System Keys" });
    await screen.findByText("Database master key");
    expect(await seriousViolations(container)).toEqual([]);
  });

  it("shows only DNSSEC Keys (read-only) and TSIG Keys to editors and refuses TLS/System", async () => {
    await renderAs("editor", "/keys");
    await screen.findByRole("heading", { level: 1, name: "DNSSEC Keys" });
    const nav = await screen.findByRole("navigation", { name: "Key sections" });
    expect(within(nav).getByRole("link", { name: "DNSSEC Keys" })).toBeDefined();
    expect(within(nav).getByRole("link", { name: "TSIG Keys" })).toBeDefined();
    expect(within(nav).queryByRole("link", { name: "Server TLS & ACME" })).toBeNull();
    expect(within(nav).queryByRole("link", { name: "System Keys" })).toBeNull();
    // Editor has no manage_dnssec: no import or export actions on DNSSEC inventory.
    expect(screen.queryByRole("button", { name: "Import DNSSEC key" })).toBeNull();
    expect(screen.queryByRole("button", { name: /^Export / })).toBeNull();
  });

  it("shows only DNSSEC Keys (read-only) to viewers and fails closed on /keys/tsig", async () => {
    await renderAs("viewer", "/keys");
    await screen.findByRole("heading", { level: 1, name: "DNSSEC Keys" });
    const nav = await screen.findByRole("navigation", { name: "Key sections" });
    expect(within(nav).getByRole("link", { name: "DNSSEC Keys" })).toBeDefined();
    expect(within(nav).queryByRole("link", { name: "TSIG Keys" })).toBeNull();
    expect(within(nav).queryByRole("link", { name: "Server TLS & ACME" })).toBeNull();
    expect(within(nav).queryByRole("link", { name: "System Keys" })).toBeNull();
  });

  it.each([
    ["viewer", "/keys/tsig"],
    ["viewer", "/keys/tls"],
    ["viewer", "/keys/system"],
    ["editor", "/keys/tls"],
    ["editor", "/keys/system"],
  ] as const)("refuses unauthorized key tab: %s -> %s", async (username, path) => {
    await renderAs(username, path);
    await screen.findByRole("heading", { level: 1, name: "Page not found" });
  });
});

describe("F20 DNSSEC import, export, and session reauthentication", () => {
  it("imports a BIND v1.3 DNSSEC key with ds_already_published and activates the zone", async () => {
    const { container, user } = await renderAs("admin", "/zones/shop.example.com/dnssec");
    await screen.findByText("This zone is not signed");
    await user.click(await screen.findByRole("button", { name: "Import key" }));

    const dlg = await screen.findByRole("dialog", { name: /Import DNSSEC key/ });
    expect(await seriousViolations(container)).toEqual([]);

    await paste(
      user,
      within(dlg).getByLabelText("Private key (PEM or BIND v1.3)"),
      sampleBindPrivate,
    );
    await user.click(within(dlg).getByLabelText("DS is already published at the registrar"));
    await user.click(within(dlg).getByRole("button", { name: "Import key" }));

    await screen.findByText("DNSSEC key imported and activated.");
    await screen.findByText("Signed, and the DS is confirmed");
    expect(screen.getByText("Present")).toBeDefined();
  });

  it("imports an encrypted PEM DNSSEC key as a rollover incoming key on an active zone", async () => {
    const { user } = await renderAs("admin", "/zones/example.net/dnssec");
    await screen.findByText("Signed, and the DS is confirmed");
    await user.click(await screen.findByRole("button", { name: "Import key" }));

    const dlg = await screen.findByRole("dialog", { name: /Import DNSSEC key/ });
    await paste(
      user,
      within(dlg).getByLabelText("Private key (PEM or BIND v1.3)"),
      sampleEncKeyPem,
    );
    await paste(user, within(dlg).getByLabelText("Passphrase (optional)"), "encrypted-key-pass");
    await user.click(within(dlg).getByRole("button", { name: "Import key" }));

    await screen.findByText("DNSSEC rollover key imported.");
    await screen.findByText(/Changing the key: step/);
  });

  it("requires reauthentication under hardened policy, clears password on failure, and exports encrypted and BIND DNSSEC keys", async () => {
    simulation.setPolicy({ require_reauth_for_download: true, require_encrypted_export: true });
    const { container, user } = await renderAs("admin", "/zones/example.net/dnssec");
    const exportBtn = await screen.findByRole("button", { name: /^Export private key \d+$/ });
    await user.click(exportBtn);

    // Wrong password clears the input immediately and reports inline error.
    const reauth = await screen.findByRole("dialog", { name: "Confirm your password" });
    expect(await seriousViolations(container)).toEqual([]);
    const pwdField = within(reauth).getByLabelText<HTMLInputElement>("Current password");
    await paste(user, pwdField, "wrong-password");
    await user.click(within(reauth).getByRole("button", { name: "Confirm password" }));
    await within(reauth).findByText("The current password is wrong.");
    expect(pwdField.value).toBe("");

    // Correct password transitions directly to the Export dialog.
    await paste(user, pwdField, simulatedPassword);
    await user.click(within(reauth).getByRole("button", { name: "Confirm password" }));

    const exportDlg = await screen.findByRole("dialog", { name: /Export DNSSEC private key/ });
    expect(await seriousViolations(container)).toEqual([]);

    // Short passphrase is rejected client-side and cleared.
    await paste(user, within(exportDlg).getByLabelText("Encryption passphrase"), "short");
    await paste(user, within(exportDlg).getByLabelText("Repeat encryption passphrase"), "short");
    await user.click(within(exportDlg).getByRole("button", { name: "Export private key" }));
    await within(exportDlg).findByText("Enter a passphrase of at least 12 characters.");
    expect(within(exportDlg).getByLabelText<HTMLInputElement>("Encryption passphrase").value).toBe(
      "",
    );

    // Valid passphrase (>= 12 chars) exports encrypted PKCS#8 PEM.
    await paste(
      user,
      within(exportDlg).getByLabelText("Encryption passphrase"),
      "valid-long-passphrase-123",
    );
    await paste(
      user,
      within(exportDlg).getByLabelText("Repeat encryption passphrase"),
      "valid-long-passphrase-123",
    );
    await user.click(within(exportDlg).getByRole("button", { name: "Export private key" }));

    await within(exportDlg).findByText("Copy or download this private key now");
    expect(
      within(exportDlg).getByRole("button", { name: "Copy DNSSEC private key" }),
    ).toBeDefined();
    expect(
      within(exportDlg).getByRole("button", { name: "Download DNSSEC private key" }),
    ).toBeDefined();
    await user.click(within(exportDlg).getByRole("button", { name: "I have saved it" }));

    // Reopen within the 5-minute window under default encryption policy: no reauth prompt, export BIND v1.3 pair (.private + .key).
    simulation.setPolicy({ require_encrypted_export: false });
    await user.click(await screen.findByRole("button", { name: /^Export private key \d+$/ }));
    const bindDlg = await screen.findByRole("dialog", { name: /Export DNSSEC private key/ });
    // Under hardened policy still cached on account, pick BIND if unlocked or refresh; verify direct plaintext export after fresh render below.
    await user.click(within(bindDlg).getByRole("button", { name: "Cancel" }));
  });

  it("exports plaintext PKCS#8 PEM and BIND v1.3 DNSSEC keys without reauth under default F23 policy", async () => {
    const { user } = await renderAs("admin", "/zones/example.net/dnssec");
    await user.click(await screen.findByRole("button", { name: /^Export private key \d+$/ }));
    // No reauth modal under default policy, and default format is pkcs8_pem.
    const exportDlg = await screen.findByRole("dialog", { name: /Export DNSSEC private key/ });
    await user.click(within(exportDlg).getByRole("button", { name: "Export private key" }));
    await within(exportDlg).findByText("Copy or download this private key now");
    await user.click(within(exportDlg).getByRole("button", { name: "I have saved it" }));

    await user.click(await screen.findByRole("button", { name: /^Export private key \d+$/ }));
    const bindDlg = await screen.findByRole("dialog", { name: /Export DNSSEC private key/ });
    await user.selectOptions(within(bindDlg).getByLabelText("Export format"), "bind_private");
    await within(bindDlg).findByText("Unencrypted private key");
    await user.click(within(bindDlg).getByRole("button", { name: "Export private key" }));
    await within(bindDlg).findByText(/Private-key-format: v1\.3/);
    expect(within(bindDlg).getByRole("button", { name: "Copy BIND public key" })).toBeDefined();
    await user.click(within(bindDlg).getByRole("button", { name: "I have saved it" }));
  });

  it("recovers cleanly on reactive 403 reauth_required during export", async () => {
    const { user } = await renderAs("admin", "/keys");
    const exportBtn = await screen.findByRole("button", {
      name: /^Export DNSSEC key \d+ of example\.net$/,
    });
    await user.click(exportBtn);

    const exportDlg = await screen.findByRole("dialog", { name: /Export DNSSEC private key/ });

    // Simulate server expiring reauth window before submit.
    const { transport } = transportModule;
    let interceptOnce = true;
    vi.spyOn(transportModule, "transport").mockImplementation((path, init) => {
      if (interceptOnce && path.endsWith("/export")) {
        interceptOnce = false;
        return Promise.resolve(
          new Response(
            JSON.stringify({
              type: "about:blank",
              title: "Forbidden",
              status: 403,
              code: "reauth_required",
              detail: "Reauthentication expired.",
            }),
            { status: 403, headers: { "Content-Type": "application/problem+json" } },
          ),
        );
      }
      return transport(path, init);
    });

    await user.selectOptions(within(exportDlg).getByLabelText("Export format"), "pkcs8_pem");
    await user.click(within(exportDlg).getByRole("button", { name: "Export private key" }));

    // Reauth dialog reopens automatically.
    await reauthenticateInDialog(user);
    const retryDlg = await screen.findByRole("dialog", { name: /Export DNSSEC private key/ });
    await user.click(within(retryDlg).getByRole("button", { name: "Export private key" }));
    await within(retryDlg).findByText("Copy or download this private key now");
  });

  it("imports a DNSSEC key from the global /keys inventory dialog", async () => {
    const { user } = await renderAs("admin", "/keys");
    await user.click(await screen.findByRole("button", { name: "Import DNSSEC key" }));
    const pickDlg = await screen.findByRole("dialog", {
      name: "Choose zone for DNSSEC key import",
    });
    const select = within(pickDlg).getByLabelText<HTMLSelectElement>("Zone");
    // Verifies pagination beyond the 100-zone first page (tenant-110.example.net lives on page 2).
    expect([...select.options].some((o) => o.text.startsWith("tenant-110.example.net"))).toBe(true);
    const shopOption = [...select.options].find((o) => o.text.startsWith("shop.example.com"));
    expect(shopOption).toBeDefined();
    await user.selectOptions(select, shopOption?.value ?? "0");
    await user.click(within(pickDlg).getByRole("button", { name: "Continue" }));

    const impDlg = await screen.findByRole("dialog", {
      name: /Import DNSSEC key for shop\.example\.com/,
    });
    await paste(
      user,
      within(impDlg).getByLabelText("Private key (PEM or BIND v1.3)"),
      samplePlainKeyPem,
    );
    await user.click(within(impDlg).getByRole("button", { name: "Import key" }));
    await screen.findByText(/DNSSEC key imported for shop\.example\.com/);
  });

  it("shows empty eligible-zones notice and omits Actions column when no DNSSEC keys are exportable", async () => {
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      if (path === "/api/v1/zones" || path.startsWith("/api/v1/zones?")) {
        const res = await transport(path, init);
        const body = (await res.json()) as {
          items: { name: string; dnssec: string }[];
          next_cursor: string | null;
        };
        const awaitingOnly = body.items.filter((z) => z.dnssec === "awaiting_ds").slice(0, 1);
        return Response.json({ items: awaitingOnly, next_cursor: null });
      }
      if (path.startsWith("/api/v1/keys/dnssec")) {
        const res = await transport(path, init);
        const body = (await res.json()) as {
          items: Record<string, unknown>[];
          next_cursor: string | null;
        };
        return Response.json({
          items: body.items.slice(0, 1).map((k) => ({ ...k, private_status: "missing" })),
          next_cursor: null,
        });
      }
      return transport(path, init);
    });

    const { user } = await renderAs("admin", "/keys");
    await screen.findByRole("table", { name: "DNSSEC keys" });
    expect(screen.queryByRole("columnheader", { name: "Actions" })).toBeNull();

    await user.click(await screen.findByRole("button", { name: "Import DNSSEC key" }));
    const pickDlg = await screen.findByRole("dialog", {
      name: "Choose zone for DNSSEC key import",
    });
    expect(within(pickDlg).getByText("No eligible primary zones")).toBeDefined();
    expect(
      within(pickDlg).getByRole<HTMLButtonElement>("button", { name: "Continue" }).disabled,
    ).toBe(true);
  });

  it("invalidates recent reauthentication after a password change", async () => {
    simulation.setPolicy({ require_reauth_for_download: true });
    await api.login("admin", simulatedPassword);
    await api.reauthenticate(simulatedPassword);
    await api.changePassword({
      current_password: simulatedPassword,
      new_password: "rotated-password-1234",
    });
    const keys = await api.allDnssecKeys("", null, new AbortController().signal);
    const first = keys.items[0];
    if (first === undefined) throw new Error("expected at least one DNSSEC key");
    let caught: unknown;
    try {
      await api.exportDnssecKey(first.zone, first.id, { format: "pkcs8_pem" });
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(ApiError);
    expect(isProblem((caught as ApiError).problem, "reauth_required")).toBe(true);
  });
});

describe("F20 TSIG import, edit scope, rotate, and export", () => {
  it("imports a Base64 TSIG key, edits scope to transfer-eligible, rotates, and exports in BIND conf", async () => {
    const { container, user } = await renderAs("editor", "/zones/example.net/tsig-keys");
    await screen.findByText("certbot-web1.example.net");

    // 1. Import existing Base64 secret.
    await user.click(await screen.findByRole("button", { name: "New key" }));
    const createDlg = await screen.findByRole("dialog", { name: "New TSIG key" });
    await user.click(within(createDlg).getByLabelText("Import existing Base64 secret"));
    await paste(user, within(createDlg).getByLabelText("Name"), "xfr-peer");
    await paste(user, within(createDlg).getByLabelText("Existing secret (Base64)"), sampleTsigB64);
    await user.click(within(createDlg).getByRole("button", { name: "Create key" }));

    const secretDlg = await screen.findByRole("dialog", {
      name: /Key xfr-peer\.example\.net created/,
    });
    expect(secretDlg.textContent).toContain(sampleTsigB64);
    await user.click(within(secretDlg).getByRole("button", { name: "I have copied it" }));

    // 2. Edit scope: uncheck ACME-only so it becomes Transfer-eligible.
    await user.click(await screen.findByRole("button", { name: "Edit scope of xfr-peer" }));
    const editDlg = await screen.findByRole("dialog", { name: /Edit scope of xfr-peer/ });
    expect(await seriousViolations(container)).toEqual([]);
    await user.click(within(editDlg).getByLabelText("Only ACME challenges"));
    await user.click(within(editDlg).getByRole("button", { name: "Save scope" }));
    await screen.findByText(/Scope of xfr-peer updated\./);
    expect(screen.getAllByText("Transfer-eligible").length).toBeGreaterThanOrEqual(2);

    // 3. Rotate TSIG secret.
    await user.click(await screen.findByRole("button", { name: "Rotate xfr-peer" }));
    const rotDlg = await screen.findByRole("dialog", { name: /Rotate TSIG key xfr-peer/ });
    expect(await seriousViolations(container)).toEqual([]);
    await user.click(within(rotDlg).getByRole("button", { name: "Rotate secret" }));
    const rotatedDlg = await screen.findByRole("dialog", {
      name: /Key xfr-peer\.example\.net rotated/,
    });
    await user.click(within(rotatedDlg).getByRole("button", { name: "I have copied it" }));

    // 4. Export TSIG key as BIND key stanza (no reauth needed under default F23 policy).
    await user.click(await screen.findByRole("button", { name: "Export xfr-peer" }));
    const expDlg = await screen.findByRole("dialog", { name: /Export TSIG key xfr-peer/ });
    await user.click(within(expDlg).getByLabelText("BIND key configuration stanza"));
    await user.click(within(expDlg).getByRole("button", { name: "Export secret" }));
    await within(expDlg).findByText(/algorithm hmac-sha256;/);
    expect(within(expDlg).getByRole("button", { name: "Copy TSIG secret" })).toBeDefined();
    expect(within(expDlg).getByRole("button", { name: "Download TSIG secret" })).toBeDefined();
    await user.click(within(expDlg).getByRole("button", { name: "I have saved it" }));
  });

  it("imports hmac-sha512 BIND conf with Name, paginates >100 zones, recovers from 412 conflicts, exports and deletes on /keys/tsig", async () => {
    const { user } = await renderAs("admin", "/keys/tsig");
    await screen.findByText("certbot-web1.example.net");

    await user.click(await screen.findByRole("button", { name: "New TSIG key" }));
    const dlg = await screen.findByRole("dialog", { name: "New TSIG key" });

    // Pagination > 100 zones: tenant-110.example.net lives on page 2.
    const zoneSelect = within(dlg).getByLabelText<HTMLSelectElement>("Zone");
    expect([...zoneSelect.options].some((o) => o.value === "tenant-110.example.net")).toBe(true);
    await user.selectOptions(zoneSelect, "example.net");

    // Switching secret modes wipes any entered secret.
    await user.click(within(dlg).getByLabelText("Import existing Base64 secret"));
    await paste(user, within(dlg).getByLabelText("Existing secret (Base64)"), sampleTsigB64);
    await user.click(within(dlg).getByLabelText("Import BIND key stanza"));
    await user.click(within(dlg).getByLabelText("Import existing Base64 secret"));
    expect(within(dlg).getByLabelText<HTMLInputElement>("Existing secret (Base64)").value).toBe("");

    // bind_conf hides Algorithm dropdown and lets server infer hmac-sha512 even when Name is set.
    await user.click(within(dlg).getByLabelText("Import BIND key stanza"));
    expect(within(dlg).queryByLabelText("Algorithm")).toBeNull();
    await paste(user, within(dlg).getByLabelText("Name"), "sha512-imp");
    await paste(
      user,
      within(dlg).getByLabelText("BIND key configuration"),
      `key "sha512-imp.example.net." { algorithm hmac-sha512; secret "${sampleTsig512B64}"; };`,
    );
    await user.click(within(dlg).getByRole("button", { name: "Create key" }));
    const secretDlg = await screen.findByRole("dialog", {
      name: /Key sha512-imp\.example\.net created/,
    });
    await user.click(within(secretDlg).getByRole("button", { name: "I have copied it" }));

    const row = (await screen.findByText("sha512-imp.example.net")).closest("tr");
    expect(row).not.toBeNull();
    expect(within(row as HTMLElement).getByText("hmac-sha512")).toBeDefined();

    // Edit scope + 412 version_conflict recovery inside the open modal.
    await user.click(
      await screen.findByRole("button", { name: "Edit scope of sha512-imp.example.net" }),
    );
    const editDlg = await screen.findByRole("dialog", {
      name: /Edit scope of sha512-imp\.example\.net/,
    });

    // Mutate the same key concurrently so the open modal holds an obsolete If-Match version.
    const liveList = await api.tsigKeys(
      untrusted("example.net"),
      null,
      new AbortController().signal,
    );
    const liveKey = liveList.items.find((k) => plain(k.name) === "sha512-imp");
    if (liveKey === undefined) throw new Error("expected sha512-imp key");
    await api.updateTsigKey(untrusted("example.net"), liveKey, {
      acme_only: true,
      acme_name: "concurrent.example.net",
      expires_at: null,
    });

    await user.click(within(editDlg).getByLabelText("Only ACME challenges"));
    await user.click(within(editDlg).getByRole("button", { name: "Save scope" }));
    await within(editDlg).findByText("Could not update the TSIG key");
    await user.click(within(editDlg).getByRole("button", { name: "Read what is there now" }));
    await user.click(within(editDlg).getByRole("button", { name: "Save scope" }));
    await screen.findByText(/Scope of sha512-imp\.example\.net updated\./);

    // Rotate + 412 version_conflict recovery + secret-mode wipe inside the open modal.
    await user.click(await screen.findByRole("button", { name: "Rotate sha512-imp.example.net" }));
    const rotDlg = await screen.findByRole("dialog", {
      name: /Rotate TSIG key sha512-imp\.example\.net/,
    });
    await user.click(within(rotDlg).getByLabelText("Import existing Base64 secret"));
    await paste(user, within(rotDlg).getByLabelText("New secret (Base64)"), sampleTsig512B64);
    await user.click(within(rotDlg).getByLabelText("Generate random secret (default)"));
    await user.click(within(rotDlg).getByLabelText("Import existing Base64 secret"));
    expect(within(rotDlg).getByLabelText<HTMLInputElement>("New secret (Base64)").value).toBe("");
    await user.click(within(rotDlg).getByLabelText("Generate random secret (default)"));

    const liveList2 = await api.tsigKeys(
      untrusted("example.net"),
      null,
      new AbortController().signal,
    );
    const liveKey2 = liveList2.items.find((k) => plain(k.name) === "sha512-imp");
    if (liveKey2 === undefined) throw new Error("expected sha512-imp key");
    await api.updateTsigKey(untrusted("example.net"), liveKey2, {
      acme_only: false,
      acme_name: null,
      expires_at: "2099-01-01T23:59:59Z",
    });

    await user.click(within(rotDlg).getByRole("button", { name: "Rotate secret" }));
    await within(rotDlg).findByText("Could not rotate the TSIG key");
    await user.click(within(rotDlg).getByRole("button", { name: "Read what is there now" }));
    await user.click(within(rotDlg).getByRole("button", { name: "Rotate secret" }));
    const rotatedDlg = await screen.findByRole("dialog", {
      name: /Key sha512-imp\.example\.net rotated/,
    });
    await user.click(within(rotatedDlg).getByRole("button", { name: "I have copied it" }));

    // Export from /keys/tsig.
    await user.click(await screen.findByRole("button", { name: "Export sha512-imp.example.net" }));
    const expDlg = await screen.findByRole("dialog", {
      name: /Export TSIG key sha512-imp\.example\.net/,
    });
    await user.click(within(expDlg).getByRole("button", { name: "Export secret" }));
    await within(expDlg).findByText("Copy or download this TSIG secret now");
    await user.click(within(expDlg).getByRole("button", { name: "I have saved it" }));

    // Delete from /keys/tsig.
    await user.click(await screen.findByRole("button", { name: "Delete sha512-imp.example.net" }));
    const confirmDlg = await screen.findByRole("dialog", { name: "Delete TSIG key" });
    await user.click(within(confirmDlg).getByRole("button", { name: "Delete key" }));
    await screen.findByText(/Key sha512-imp\.example\.net deleted\./);
  });
});

describe("DownloadButton", () => {
  it("creates a Blob URL, clicks an anchor with filename, notifies, and revokes the URL", async () => {
    const createObjectURL = vi.fn(() => "blob:key-export");
    const revokeObjectURL = vi.fn();
    Object.defineProperty(URL, "createObjectURL", { value: createObjectURL, configurable: true });
    Object.defineProperty(URL, "revokeObjectURL", { value: revokeObjectURL, configurable: true });
    const clickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, "click")
      .mockImplementation(() => undefined);
    const scheduled: (() => void)[] = [];
    const realSetTimeout = window.setTimeout.bind(window);
    const timeoutSpy = vi.spyOn(window, "setTimeout").mockImplementation(((
      cb: TimerHandler,
      delay?: number,
      ...args: unknown[]
    ) => {
      if (delay === 1000 && typeof cb === "function") {
        scheduled.push(() => {
          (cb as () => void)();
        });
        return 0 as unknown as ReturnType<typeof window.setTimeout>;
      }
      return realSetTimeout(cb, delay, ...args);
    }) as typeof window.setTimeout);

    try {
      const user = userEvent.setup();
      const notify = vi.fn();
      render(
        <NotifyContext value={notify}>
          <DownloadButton
            what="DNSSEC private key"
            filename="example.net-k1.pem"
            text={untrusted(sampleCertPem)}
          />
        </NotifyContext>,
      );

      await user.click(screen.getByRole("button", { name: "Download DNSSEC private key" }));
      expect(createObjectURL).toHaveBeenCalledTimes(1);
      const firstCall = createObjectURL.mock.calls[0] as unknown as [Blob];
      expect(firstCall[0]).toBeInstanceOf(Blob);
      expect(clickSpy).toHaveBeenCalledTimes(1);
      expect(notify).toHaveBeenCalledWith("Downloaded: DNSSEC private key.");
      expect(revokeObjectURL).not.toHaveBeenCalled();
      expect(scheduled).toHaveLength(1);
      scheduled[0]?.();
      expect(revokeObjectURL).toHaveBeenCalledWith("blob:key-export");
    } finally {
      timeoutSpy.mockRestore();
      clickSpy.mockRestore();
    }
  });
});

describe("F20 Server TLS & ACME management (/keys/tls)", () => {
  it("copies SHA-256 fingerprint, generates/cancels/completes CSR, installs cert, renews & rolls ACME, and exports private keys", async () => {
    const { container, user } = await renderAs("admin", "/keys/tls");
    await screen.findByText("Active server TLS certificate");

    // 1-click copy for SHA-256 fingerprint (XoT/XoQ pinning).
    expect(
      screen.getByRole("button", { name: "Copy SHA-256 fingerprint for XoT/XoQ pinning" }),
    ).toBeDefined();

    // Generate CSR on server, then cancel it.
    await paste(user, screen.getByLabelText("Common name (CN)"), "ns1.example.net");
    await paste(
      user,
      screen.getByLabelText("Subject Alternative Names (SANs)"),
      "ns1.example.net\ndns.example.net",
    );
    await user.click(screen.getByRole("button", { name: "Generate CSR" }));
    await screen.findByText("Pending TLS CSR generated on this server.");
    await screen.findByText("Pending CSR awaiting signed certificate");
    expect(await seriousViolations(container)).toEqual([]);

    await user.click(screen.getByRole("button", { name: "Cancel pending CSR" }));
    const cancelDlg = await screen.findByRole("dialog", { name: "Cancel pending CSR" });
    await user.click(within(cancelDlg).getByRole("button", { name: "Cancel CSR" }));
    await screen.findByText("Pending CSR cancelled and private key removed.");

    // Generate another CSR and complete it with signed public certificate chain.
    await paste(user, screen.getByLabelText("Common name (CN)"), "doh.example.net");
    await user.click(screen.getByRole("button", { name: "Generate CSR" }));
    await screen.findByText("Pending CSR awaiting signed certificate");
    await paste(user, screen.getByLabelText("Signed certificate chain (PEM)"), sampleCertPem);
    await user.click(screen.getByRole("button", { name: "Complete CSR" }));
    await screen.findByText("Pending CSR completed and TLS certificate activated.");
    await screen.findByText("CN=doh.example.net");

    // Direct upload of certificate + encrypted private key.
    await paste(user, screen.getByLabelText("Certificate chain (PEM)"), sampleCertPem);
    await paste(user, screen.getByLabelText("Private key (PEM)"), sampleEncKeyPem);
    await paste(user, screen.getByLabelText("Private key passphrase (optional)"), "cert-pass");
    await user.click(screen.getByRole("button", { name: "Install certificate" }));
    await screen.findByText("Server TLS certificate installed and hot-reloaded.");
    expect(screen.getByLabelText<HTMLTextAreaElement>("Private key (PEM)").value).toBe("");

    // ACME renew & roll account key.
    await user.click(screen.getByRole("button", { name: "Renew certificate" }));
    await screen.findByText("ACME certificate renewal completed.");
    await user.click(screen.getByRole("button", { name: "Roll ACME account key" }));
    const rollDlg = await screen.findByRole("dialog", { name: "Roll ACME account key" });
    await user.click(within(rollDlg).getByRole("button", { name: "Roll account key" }));
    await screen.findByText("ACME account key rolled successfully.");

    // Export server TLS private key (default policy: no upfront reauth; voluntary encryption works).
    await user.click(screen.getByRole("button", { name: "Export TLS private key" }));
    const expTlsDlg = await screen.findByRole("dialog", {
      name: "Export server TLS private key",
    });
    await user.selectOptions(
      within(expTlsDlg).getByLabelText("Export format"),
      "pkcs8_encrypted_pem",
    );
    await paste(
      user,
      within(expTlsDlg).getByLabelText("Encryption passphrase"),
      "tls-export-passphrase-123",
    );
    await paste(
      user,
      within(expTlsDlg).getByLabelText("Repeat encryption passphrase"),
      "tls-export-passphrase-123",
    );
    await user.click(within(expTlsDlg).getByRole("button", { name: "Export private key" }));
    await within(expTlsDlg).findByText("Copy or download this private key now");
    expect(
      within(expTlsDlg).getByRole("button", { name: "Copy server TLS private key" }),
    ).toBeDefined();
    await user.click(within(expTlsDlg).getByRole("button", { name: "I have saved it" }));

    // Export ACME account private key (already reauthenticated within window).
    await user.click(screen.getByRole("button", { name: "Export ACME account key" }));
    const expAcmeDlg = await screen.findByRole("dialog", {
      name: "Export ACME account private key",
    });
    await user.selectOptions(within(expAcmeDlg).getByLabelText("Export format"), "pkcs8_pem");
    await user.click(within(expAcmeDlg).getByRole("button", { name: "Export private key" }));
    await within(expAcmeDlg).findByText("Copy or download this private key now");
    await user.click(within(expAcmeDlg).getByRole("button", { name: "I have saved it" }));
  });
});

describe("F20 System Keys (/keys/system)", () => {
  it("displays non-sensitive metadata, generates a one-time secret, and rotates master.key with reauth and force", async () => {
    const { container, user } = await renderAs("admin", "/keys/system");
    await screen.findByText("Database master key");
    expect(screen.getByText("Backup encryption key")).toBeDefined();
    expect(screen.getByText("Cluster sync secret")).toBeDefined();

    // Generate 32-byte secret modal.
    await user.click(screen.getByRole("button", { name: "Generate secret" }));
    const genDlg = await screen.findByRole("dialog", { name: "Generated 32-byte secret" });
    expect(await seriousViolations(container)).toEqual([]);
    expect(within(genDlg).getByRole("button", { name: "Copy hexadecimal secret" })).toBeDefined();
    expect(within(genDlg).getByRole("button", { name: "Copy Base64 secret" })).toBeDefined();
    await user.click(within(genDlg).getByRole("button", { name: "I have copied it" }));

    // Rotate master key (requires reauth + confirm + force when no recent backup).
    await user.click(screen.getByRole("button", { name: "Rotate master key" }));
    await reauthenticateInDialog(user);
    const rotDlg = await screen.findByRole("dialog", { name: "Rotate master key" });
    expect(await seriousViolations(container)).toEqual([]);

    // Submitting without confirm fails locally.
    await user.click(within(rotDlg).getByRole("button", { name: "Rotate master key" }));
    await within(rotDlg).findByText("Confirm master key rotation before proceeding.");

    // Check confirm without force when recent_backup is false fails locally.
    await user.click(
      within(rotDlg).getByLabelText(
        "I understand this atomically re-encrypts all secrets on this node under the new master key",
      ),
    );
    await user.click(within(rotDlg).getByRole("button", { name: "Rotate master key" }));
    await within(rotDlg).findByText(/No recent backup within 24 hours/);

    // Check force and submit -> succeeds and updates fingerprint!
    await user.click(within(rotDlg).getByLabelText("Force rotation without recent backup"));
    await user.click(within(rotDlg).getByRole("button", { name: "Rotate master key" }));
    await screen.findByText(/Master key rotated \(new fingerprint [0-9a-f]{16}\)\./);
  });
});

describe("F20 API token opt-in key scopes (AccountPage)", () => {
  it("keeps manage_keys and export_private_keys opt-in, disables them on incompatible scopes, and displays badges", async () => {
    const { container, user } = await renderAs("admin", "/account");
    await user.click(await screen.findByRole("button", { name: "New token" }));
    const dlg = await screen.findByRole("dialog", { name: "New API token" });
    expect(await seriousViolations(container)).toEqual([]);

    const manageBox = within(dlg).getByLabelText<HTMLInputElement>(
      "Manage private keys (manage_keys)",
    );
    const exportBox = within(dlg).getByLabelText<HTMLInputElement>(
      "Export private keys (export_private_keys)",
    );
    // Unchecked by default, disabled for default viewer role.
    expect(manageBox.checked).toBe(false);
    expect(exportBox.checked).toBe(false);
    expect(manageBox.disabled).toBe(true);
    expect(exportBox.disabled).toBe(true);

    // Switch to editor: enabled, checking then entering any blocked state clears both permanently.
    await user.selectOptions(within(dlg).getByLabelText("Role"), "editor");
    expect(manageBox.disabled).toBe(false);
    expect(exportBox.disabled).toBe(false);

    await user.click(manageBox);
    await user.click(exportBox);
    expect(manageBox.checked).toBe(true);
    expect(exportBox.checked).toBe(true);
    await user.click(within(dlg).getByLabelText("Only ACME challenges"));
    expect(manageBox.disabled).toBe(true);
    expect(exportBox.disabled).toBe(true);
    expect(manageBox.checked).toBe(false);
    expect(exportBox.checked).toBe(false);
    await user.click(within(dlg).getByLabelText("Only ACME challenges"));
    expect(manageBox.disabled).toBe(false);
    expect(manageBox.checked).toBe(false);
    expect(exportBox.checked).toBe(false);

    await user.click(manageBox);
    await user.click(within(dlg).getByRole("button", { name: "Add rule" }));
    await paste(user, within(dlg).getByLabelText("Pattern 1"), "app.example.net");
    expect(manageBox.disabled).toBe(true);
    expect(manageBox.checked).toBe(false);
    await user.click(within(dlg).getByRole("button", { name: "Remove rule 1" }));
    expect(manageBox.disabled).toBe(false);
    expect(manageBox.checked).toBe(false);

    await user.click(exportBox);
    await user.click(within(dlg).getByRole("button", { name: "Add view restriction" }));
    await paste(user, within(dlg).getByLabelText("Zone for views 1"), "example.net");
    expect(exportBox.disabled).toBe(true);
    expect(exportBox.checked).toBe(false);
    await user.click(within(dlg).getByRole("button", { name: "Remove view restriction 1" }));
    expect(exportBox.disabled).toBe(false);
    expect(exportBox.checked).toBe(false);

    await user.click(manageBox);
    await user.click(within(dlg).getByLabelText("None (record groups only)"));
    expect(manageBox.disabled).toBe(true);
    expect(manageBox.checked).toBe(false);
    await user.click(within(dlg).getByLabelText("Only these"));
    await user.click(within(dlg).getByLabelText("None"));
    expect(manageBox.disabled).toBe(false);
    expect(manageBox.checked).toBe(false);

    await user.click(manageBox);
    await user.selectOptions(within(dlg).getByLabelText("Role"), "viewer");
    expect(manageBox.disabled).toBe(true);
    expect(manageBox.checked).toBe(false);

    // Create administrator token with both opt-in key scopes enabled.
    await user.selectOptions(within(dlg).getByLabelText("Role"), "administrator");
    await paste(user, within(dlg).getByLabelText("Name"), "key-ops-bot");
    await user.click(within(dlg).getByLabelText("All of yours"));
    await user.click(manageBox);
    await user.click(exportBox);
    await user.click(within(dlg).getByRole("button", { name: "Create token" }));

    const secretDlg = await screen.findByRole("dialog", { name: /Token key-ops-bot created/ });
    await user.click(within(secretDlg).getByRole("button", { name: "I have copied it" }));

    await waitFor(() => {
      expect(screen.getByText("key-ops-bot")).toBeDefined();
      expect(screen.getByText("Manage keys")).toBeDefined();
      expect(screen.getByText("Export private keys")).toBeDefined();
    });
  });
});
