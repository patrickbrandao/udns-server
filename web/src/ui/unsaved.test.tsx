import { act, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { simulatedPassword } from "../mock/state";
import { paste, renderAs } from "../test/render";
import { isLost } from "./unsaved";

const button = (name: string | RegExp) => screen.findByRole("button", { name });
const dialog = async (name: string) => within(await screen.findByRole("dialog", { name }));
const question = () => dialog("Discard what was not saved?");

describe("what going to another address loses", () => {
  const form = { what: "x", page: "/users/editor" };
  const zone = { what: "x", page: "/zones/a/history", keptBelow: "/zones/a" };
  const zoneView = {
    what: "x",
    page: "/zones/a",
    keptBelow: "/zones/a",
    losesOn: ({ pathname, search }: { pathname: string; search: string }) =>
      pathname === "/zones/a" && (new URLSearchParams(search).get("view") ?? "").trim() !== "corp",
  };

  it.each([
    ["a form, in its own page", form, "/users/editor", "", false],
    ["a form, above it", form, "/users", "", true],
    ["a form, below it", form, "/users/editor/x", "", true],
    ["a form, beside it", form, "/users/editor2", "", true],
    ["the changes of a zone, in their page", zone, "/zones/a/history", "", false],
    ["the changes of a zone, in the zone", zone, "/zones/a", "", false],
    ["the changes of a zone, in another section", zone, "/zones/a/dnssec", "", false],
    ["the changes of a zone, in one with a longer name", zone, "/zones/ab", "", true],
    ["the changes of a zone, above it", zone, "/zones", "", true],
    [
      "a zone view, in the same view with filters",
      zoneView,
      "/zones/a",
      "?view=corp&name=www",
      false,
    ],
    ["a zone view, in another section of the same zone", zoneView, "/zones/a/views", "", false],
    ["a zone view, going back to default view", zoneView, "/zones/a", "", true],
    ["a zone view, going to another named view", zoneView, "/zones/a", "?view=other", true],
    ["a zone view, going to another zone", zoneView, "/zones/b", "?view=corp", true],
  ])("is known: %s", (_, item, pathname, search, lost) => {
    expect(isLost(item, pathname, search)).toBe(lost);
  });
});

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
      await paste(user, (await dialog(title)).getByLabelText(label), "typed");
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

  // Back goes to an address above or below the one of the form, which is lost all the same.
  it.each([
    [
      "editor",
      "/zones/example.net/history",
      "Records",
      [],
      "Add record set",
      "Name",
      "The new record set",
    ],
    [
      "editor",
      "/zones/example.net/dnssec",
      "Records",
      ["Select www A"],
      "Change TTL",
      "New TTL of 1 record set",
      "The new TTL",
    ],
    ["admin", "/users/editor", "Accounts", [], "New account", "User name", "The new account"],
  ] as const)(
    "is asked about when Back closes a dialog: %s from %s to %s",
    async (username, before, link, choices, opener, label, lost) => {
      const { user, router } = await renderAs(username, before);
      await user.click(await screen.findByRole("link", { name: link }));
      for (const name of choices) await user.click(await screen.findByRole("checkbox", { name }));
      await user.click(await button(opener));
      const field = within(await screen.findByRole("dialog")).getByLabelText<HTMLInputElement>(
        label,
      );
      await paste(user, field, "77");
      const typed = field.value;
      const back = async () => {
        await act(async () => {
          await router.navigate(-1);
        });
      };
      await back();
      expect((await question()).getByText(lost)).toBeDefined();
      await user.click((await question()).getByRole("button", { name: "Keep editing" }));
      expect(field.isConnected).toBe(true);
      expect(field.value).toBe(typed);
      await back();
      await user.click((await question()).getByRole("button", { name: "Discard" }));
      await waitFor(() => {
        expect(router.state.location.pathname).toBe(before);
        expect(screen.queryByRole("dialog")).toBeNull();
      });
    },
  );

  it("is asked about before the new TTL of several sets is closed", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=api");
    await user.click(await screen.findByRole("checkbox", { name: "Select api A" }));
    await user.click(await button("Change TTL"));
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).toBeNull();
    await user.click(await button("Change TTL"));
    await paste(user, (await dialog("Change TTL")).getByRole("textbox"), "0");
    await user.click((await dialog("Change TTL")).getByRole("button", { name: "Cancel" }));
    expect((await question()).getByText("The new TTL")).toBeDefined();
  });

  it("is not asked about after the account was created", async () => {
    const { user, router } = await renderAs("admin", "/users");
    await user.click(await button("New account"));
    const form = await dialog("New account");
    await paste(user, form.getByLabelText("User name"), "grace");
    await paste(user, form.getByLabelText("Temporary password"), "a temporary phrase");
    await user.click(form.getByRole("button", { name: "Create account" }));
    await screen.findByRole("heading", { level: 1, name: "Account grace" });
    expect(router.state.location.pathname).toBe("/users/grace");
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("is asked about in the form of a record only after a real change", async () => {
    const { user } = await renderAs("editor", "/zones/example.net");
    await user.click(await button("Edit @ TXT"));
    await user.click((await dialog("Edit @ TXT")).getByLabelText("Edit as text"));
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).toBeNull();

    await user.click(await button("Edit @ TXT"));
    await paste(user, (await dialog("Edit @ TXT")).getByLabelText("Text"), " more");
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

    await paste(user, screen.getByLabelText("Current password"), simulatedPassword);
    await paste(user, screen.getByLabelText("New password"), "a long phrase of mine");
    await paste(user, screen.getByLabelText("Repeat the new password"), "a long phrase of mine");
    await user.click(screen.getByRole("button", { name: "Change password" }));
    await screen.findByRole("heading", { level: 1, name: "Zones" });
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("is not asked about when the account it belongs to is deleted", async () => {
    const { user } = await renderAs("admin", "/users/viewer");
    await user.type(await screen.findByLabelText("Email"), "x");
    await user.click(await button("Delete account…"));
    const form = await dialog("Delete account");
    await paste(user, form.getByRole("textbox"), "viewer");
    await user.keyboard("{Enter}");
    await screen.findByRole("heading", { level: 1, name: "Accounts" });
    expect(screen.queryByRole("dialog")).toBeNull();
    const leaving = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(leaving);
    expect(leaving.defaultPrevented).toBe(false);
  });

  it("keeps beforeunload active when a nested dialog closes while zone drafts remain", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    await user.click(await button("Delete www AAAA"));
    await screen.findByText("1 pending change");

    await user.click(await button("Edit www A"));
    const form = await dialog("Edit www A");
    await paste(user, form.getByLabelText("TTL"), "0");
    await user.click(form.getByRole("button", { name: "Cancel" }));
    await user.click((await question()).getByRole("button", { name: "Discard" }));
    expect(screen.queryByRole("dialog")).toBeNull();

    // Pending zone draft is still present, so beforeunload must still protect the tab.
    const leaving = new Event("beforeunload", { cancelable: true });
    window.dispatchEvent(leaving);
    expect(leaving.defaultPrevented).toBe(true);
  });
});
