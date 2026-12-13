import { screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { simulatedPassword } from "../mock/state";
import { renderAs } from "../test/render";

const button = (name: string | RegExp) => screen.findByRole("button", { name });
const dialog = async (name: string) => within(await screen.findByRole("dialog", { name }));
const question = () => dialog("Discard what was not saved?");

describe("what was typed and not saved", () => {
  it.each([
    [
      "editor",
      "/zones/example.net",
      "Add record set",
      "New record set",
      "Name",
      "The new record set",
    ],
    ["editor", "/zones/example.net/tsig-keys", "New key", "New TSIG key", "Name", "The new key"],
    ["editor", "/account", "New token", "New API token", "Name", "The new token"],
    ["admin", "/users", "New account", "New account", "User name", "The new account"],
    [
      "admin",
      "/users/viewer",
      "Reset password…",
      "Reset password",
      "Temporary password",
      "The temporary password",
    ],
  ] as const)(
    "is asked about in a dialog, only when there is something: %s in %s, %s",
    async (username, path, opener, title, label, lost) => {
      const { user } = await renderAs(username, path);
      await user.click(await button(opener));
      await dialog(title);
      await user.keyboard("{Escape}");
      expect(screen.queryByRole("dialog")).toBeNull();

      await user.click(await button(opener));
      await user.type((await dialog(title)).getByLabelText(label), "typed");
      await user.keyboard("{Escape}");
      expect((await question()).getByText(lost)).toBeDefined();
      await user.keyboard("{Escape}");
      const form = await dialog(title);
      expect(form.getByLabelText<HTMLInputElement>(label).value).toBe("typed");

      await user.click(form.getByRole("button", { name: "Cancel" }));
      await user.click((await question()).getByRole("button", { name: "Discard" }));
      expect(screen.queryByRole("dialog")).toBeNull();
      await waitFor(() => {
        expect(document.activeElement).toBe(screen.getByRole("button", { name: opener }));
      });
    },
  );

  it("is asked about in the form of a record only after a real change", async () => {
    const { user } = await renderAs("editor", "/zones/example.net");
    await user.click(await button("Edit @ TXT"));
    await user.click((await dialog("Edit @ TXT")).getByLabelText("Edit as text"));
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).toBeNull();

    await user.click(await button("Edit @ TXT"));
    await user.type((await dialog("Edit @ TXT")).getByLabelText("Text"), " more");
    await user.keyboard("{Escape}");
    expect((await question()).getByText("What you typed for @ TXT")).toBeDefined();
  });

  it("is asked about before the type of a new record changes", async () => {
    const { user } = await renderAs("editor", "/zones/example.net");
    await user.click(await button("Add record set"));
    const form = await dialog("New record set");
    await user.selectOptions(form.getByLabelText("Type"), "MX");
    expect(form.getByLabelText("Preference")).toBeDefined();
    await user.type(form.getByLabelText("Mail server"), "mx1");
    await user.selectOptions(form.getByLabelText("Type"), "A");
    expect((await question()).getByText("The MX records you typed")).toBeDefined();
    await user.click((await question()).getByRole("button", { name: "Keep editing" }));
    expect(form.getByLabelText<HTMLInputElement>("Mail server").value).toBe("mx1");
    await user.selectOptions(form.getByLabelText("Type"), "A");
    await user.click((await question()).getByRole("button", { name: "Discard" }));
    expect(form.getByLabelText("IPv4 address")).toBeDefined();
  });

  it.each([
    ["/zones/new", "Zone name", "The new zone"],
    ["/zones/new-reverse", "Block of addresses", "The new reverse zone"],
    ["/users/viewer", "Email", "The details of viewer"],
    ["/users/viewer", "Give access to the zone", "The access to x"],
  ])("is asked about before leaving a page: %s, %s", async (path, label, lost) => {
    const { user, router } = await renderAs("admin", path);
    await user.type(await screen.findByLabelText(label), "x");
    const leaving = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(leaving);
    expect(leaving.defaultPrevented).toBe(true);
    await user.click(screen.getByRole("link", { name: "Servers" }));
    expect((await question()).getByText(lost)).toBeDefined();
    await user.click((await question()).getByRole("button", { name: "Keep editing" }));
    expect(router.state.location.pathname).toBe(path);
    await user.click(screen.getByRole("link", { name: "Servers" }));
    await user.click((await question()).getByRole("button", { name: "Discard" }));
    await screen.findByRole("heading", { level: 1, name: "Servers" });
  });

  it("is not asked about after it was saved, nor when nothing was typed", async () => {
    const { user } = await renderAs("admin", "/password");
    await user.type(await screen.findByLabelText("Current password"), "x");
    await user.click(screen.getByRole("link", { name: "Cancel" }));
    expect((await question()).getByText("The new password")).toBeDefined();
    await user.keyboard("{Escape}");
    await user.clear(screen.getByLabelText("Current password"));
    const leaving = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(leaving);
    expect(leaving.defaultPrevented).toBe(false);

    await user.type(screen.getByLabelText("Current password"), simulatedPassword);
    await user.type(screen.getByLabelText("New password"), "a long phrase of mine");
    await user.type(screen.getByLabelText("Repeat the new password"), "a long phrase of mine");
    await user.click(screen.getByRole("button", { name: "Change password" }));
    await screen.findByRole("heading", { level: 1, name: "Zones" });
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("is not asked about when the account it belongs to is deleted", async () => {
    const { user } = await renderAs("admin", "/users/viewer");
    await user.type(await screen.findByLabelText("Email"), "x");
    await user.click(await button("Delete account…"));
    const form = await dialog("Delete account");
    await user.type(form.getByRole("textbox"), "viewer{Enter}");
    await screen.findByRole("heading", { level: 1, name: "Accounts" });
    expect(screen.queryByRole("dialog")).toBeNull();
  });
});
