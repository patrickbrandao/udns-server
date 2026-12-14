import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import type { UserEvent } from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import * as transportModule from "../api/transport";
import { scenario } from "../mock/scenario";
import { simulatedPassword } from "../mock/state";
import { seriousViolations } from "../test/axe";
import { paste, renderAs } from "../test/render";

const field = (name: string) => screen.findByLabelText(name);
const button = (name: string | RegExp) => screen.findByRole("button", { name });
const inDialog = async () => within(await screen.findByRole("dialog"));

describe("every page", () => {
  it.each([
    ["admin", "/zones"],
    ["admin", "/zones/new"],
    ["admin", "/zones/new-reverse"],
    ["admin", "/account"],
    ["admin", "/users"],
    ["admin", "/users/editor"],
    ["admin", "/servers"],
    ["admin", "/logs"],
    ["admin", "/logs/audit"],
    ["admin", "/logs/access"],
    ["viewer", "/zones/example.net"],
    ["editor", "/zones/example.net/history"],
    ["admin", "/zones/corp.example.net/dnssec"],
    ["admin", "/zones/example.net/tsig-keys"],
    ["admin", "/zones/example.net/settings"],
  ] as const)("has no serious accessibility problem: %s in %s", async (username, path) => {
    const { container } = await renderAs(username, path);
    await waitFor(() => {
      expect(container.querySelector(".loading")).toBeNull();
    });
    expect(await seriousViolations(container)).toEqual([]);
  });

  it.each([
    "/zones",
    "/zones/example.net",
    "/zones/example.net/dnssec",
    "/zones/example.net/history",
    "/zones/example.net/tsig-keys",
    "/account",
    "/users",
    "/users/editor",
    "/servers",
    "/logs",
    "/logs/audit",
    "/logs/access",
  ])("explains an error and recovers: %s", async (path) => {
    scenario.set({ responses: "failing" });
    const { user } = await renderAs("admin", path);
    // The page of the logs has three parts, each with what it reads.
    const alerts = await screen.findAllByRole("alert");
    for (const { textContent } of alerts) {
      expect(textContent).toContain("The server could not read its database.");
    }
    scenario.set({ responses: "normal" });
    for (const again of screen.getAllByRole("button", { name: "Try again" })) {
      await user.click(again);
    }
    await waitFor(() => {
      expect(screen.queryByRole("alert")).toBeNull();
    });
  });

  it.each([
    ["/zones", "There are no zones yet."],
    ["/zones/example.net", "No record sets."],
    ["/zones/example.net/history", "No change is kept"],
    ["/zones/example.net/tsig-keys", "This zone has no TSIG keys."],
    ["/account", "You have no API tokens."],
    ["/users", "No accounts."],
    ["/servers", "No servers."],
    ["/logs", "No zone is being logged."],
    ["/logs/audit", "Nothing was recorded yet."],
    ["/logs/access", "Nothing was recorded yet."],
  ])("says when there is nothing: %s", async (path, text) => {
    scenario.set({ responses: "empty" });
    await renderAs("admin", path);
    expect(await screen.findByText(text, { exact: false })).toBeDefined();
  });
});

describe("times", () => {
  it.each([
    ["admin", "/zones"],
    ["admin", "/zones/example.net"],
    ["admin", "/zones/example.net/history"],
    ["admin", "/zones/example.com/dnssec"],
    ["editor", "/zones/example.net/tsig-keys"],
    ["editor", "/account"],
    ["admin", "/users"],
    ["admin", "/servers"],
    ["admin", "/logs/audit"],
    ["admin", "/logs/access"],
  ] as const)(
    "are in the zone of the browser with UTC beside: %s in %s",
    async (username, path) => {
      vi.stubEnv("TZ", "Asia/Tokyo");
      const { container } = await renderAs(username, path);
      await waitFor(() => {
        expect(container.querySelector(".loading")).toBeNull();
      });
      const times = [...container.querySelectorAll("main time")];
      expect(times.length).toBeGreaterThan(0);
      for (const time of times) {
        const utc = new Date(time.getAttribute("datetime") ?? "");
        const local = new Date(utc.getTime() + 9 * 3_600_000).toISOString().slice(0, 19);
        const [day = "", hour = ""] = utc.toISOString().slice(0, 19).split("T");
        const beside = local.startsWith(day) ? hour : `${day} ${hour}`;
        expect(time.textContent).toBe(`${local.replace("T", " ")} (${beside} UTC)`);
      }
    },
  );

  it("have UTC also in the names of the buttons of the history", async () => {
    vi.stubEnv("TZ", "Asia/Tokyo");
    const { container } = await renderAs("editor", "/zones/example.net/history");
    const shown = (await screen.findAllByRole("heading", { level: 2 })).map((h) => h.textContent);
    expect(shown.length).toBeGreaterThan(5);
    const names = [...container.querySelectorAll("main [aria-label]")].map((element) =>
      element.getAttribute("aria-label"),
    );
    for (const time of shown) {
      expect(time).toContain("UTC");
      expect(names.filter((name) => name?.includes(time)).length).toBeGreaterThanOrEqual(2);
    }
  });
});

describe("zones", () => {
  it("searches and loads more", async () => {
    const { user, router } = await renderAs("admin", "/zones");
    await user.click(await button("Load more"));
    expect(await screen.findByRole("link", { name: "tenant-110.example.net" })).toBeDefined();
    await paste(user, await field("Find a zone"), "corp");
    await waitFor(() => {
      expect(screen.queryByRole("link", { name: "example.net" })).toBeNull();
    });
    expect(await screen.findByRole("link", { name: "corp.example.net" })).toBeDefined();
    expect(router.state.location.search).toBe("?search=corp");
    await user.type(await field("Find a zone"), "zzz");
    expect(await screen.findByText(/No zone has/)).toBeDefined();
  });

  it("offers creation only to administrators", async () => {
    await renderAs("editor", "/zones");
    await screen.findByRole("link", { name: "example.net" });
    expect(screen.queryByRole("link", { name: "New zone" })).toBeNull();
  });

  it("creates a zone, after explaining what is wrong", async () => {
    const { user } = await renderAs("admin", "/zones/new");
    await user.click(await button("Create zone"));
    expect(screen.getByText("Enter at least one name server.")).toBeDefined();
    expect(screen.getByText("Enter a contact.")).toBeDefined();
    await paste(user, await field("Zone name"), "example.net");
    await paste(user, await field("Name servers"), "ns1.example.net, ns2.example.net");
    await paste(user, await field("Contact"), "hostmaster@example.net");
    await user.click(await button("Create zone"));
    expect(await screen.findByText("The zone example.net already exists.")).toBeDefined();
    await user.clear(await field("Zone name"));
    await paste(user, await field("Zone name"), "new.example");
    await user.click(await button("Create zone"));
    await screen.findByRole("heading", { level: 1, name: "new.example Records" });
    expect(await screen.findByText(/^ns1.example.net. hostmaster.example.net. /)).toBeDefined();
  });

  it("writes the contact as the SOA record needs it, and refuses one that does not fit", async () => {
    const { user } = await renderAs("admin", "/zones/new");
    await paste(user, await field("Zone name"), "new.example");
    await paste(user, await field("Name servers"), "ns1.example.net ns2@example.net");
    await paste(user, await field("Contact"), `${"x".repeat(64)}@example.net`);
    await user.click(await button("Create zone"));
    const contact = await field("Contact");
    expect(contact.getAttribute("aria-invalid")).toBe("true");
    const described = contact.getAttribute("aria-describedby")?.split(" ") ?? [];
    expect(described.map((id) => document.getElementById(id)?.textContent)).toContain(
      'The part before the "@" has at most 63 bytes in a DNS name.',
    );
    expect(screen.getByText(/"ns2@example.net" is not a valid name/)).toBeDefined();
    await user.clear(await field("Name servers"));
    await paste(user, await field("Name servers"), "ns1.example.net");
    await user.clear(contact);
    await paste(user, contact, "first.last@example.net");
    const hints = contact.getAttribute("aria-describedby")?.split(" ") ?? [];
    expect(hints.map((id) => document.getElementById(id)?.textContent)).toContain(
      "Mailbox of who answers for the zone. It is public. In the record: first\\.last.example.net.",
    );
    await user.click(await button("Create zone"));
    await screen.findByRole("heading", { level: 1, name: "new.example Records" });
    expect(
      await screen.findByText((text) =>
        text.startsWith("ns1.example.net. first\\.last.example.net. "),
      ),
    ).toBeDefined();
  });

  it("creates the reverse zones of a block", async () => {
    const { user, router } = await renderAs("admin", "/zones/new-reverse");
    await paste(user, await field("Block of addresses"), "198.51.100.1/24");
    await user.click(await button("Create zone"));
    expect(screen.getByText(/is not the first address/)).toBeDefined();
    await user.clear(await field("Block of addresses"));
    await paste(user, await field("Block of addresses"), "198.18.0.0/23");
    expect(screen.getByText("1.18.198.in-addr.arpa")).toBeDefined();
    await paste(user, await field("Name servers"), "ns1.example.net");
    await paste(user, await field("Contact"), "hostmaster@example.net");
    await user.click(await button("Create 2 zones"));
    await screen.findByRole("heading", { level: 1, name: "Zones" });
    expect(router.state.location.search).toBe("?search=.arpa");
  });

  it("opens a zone smaller than /24, with a slash in its name", async () => {
    const { user } = await renderAs("admin", "/zones/new-reverse");
    await paste(user, await field("Block of addresses"), "198.51.100.64/26");
    expect(screen.getByText("This block is smaller than /24")).toBeDefined();
    await paste(user, await field("Name servers"), "ns1.example.net");
    expect(screen.queryByText(/In the record:/)).toBeNull();
    await paste(user, await field("Contact"), "hostmaster@example.net");
    expect(screen.getByText("In the record: hostmaster.example.net.")).toBeDefined();
    await user.click(await button("Create zone"));
    const name = "64/26.100.51.198.in-addr.arpa";
    await screen.findByRole("heading", { level: 1, name: `${name} Records` });
    await user.click(await screen.findByRole("link", { name: "History" }));
    await screen.findByRole("heading", { level: 1, name: `${name} History` });
  });

  const fillReverse = async (user: UserEvent, block: string) => {
    await paste(user, await field("Block of addresses"), block);
    await paste(user, await field("Name servers"), "ns1.example.net");
    await paste(user, await field("Contact"), "hostmaster@example.net");
  };
  /** The names of each request that creates zones. */
  const watchCreations = (answer?: (count: number) => Response | undefined) => {
    const { transport } = transportModule;
    const sent: string[][] = [];
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      const response = await transport(path, init);
      if (init.method !== "POST") return response;
      const { names } = JSON.parse(init.body as string) as { names: string[] };
      sent.push(names);
      return answer?.(sent.length) ?? response;
    });
    return sent;
  };
  const four = [0, 1, 2, 3].map((n) => `${String(n)}.18.198.in-addr.arpa`);

  it("creates none of the reverse zones when one exists, and then only the others", async () => {
    const { user, router } = await renderAs("admin", "/zones/new-reverse");
    const taken = { nameservers: ["ns1.example.net."], contact: "hostmaster.example.net." };
    await api.createZones({ names: ["2.18.198.in-addr.arpa"], ...taken });
    const sent = watchCreations();
    await fillReverse(user, "198.18.0.0/22");
    await user.click(await button("Create 4 zones"));
    expect(await screen.findByText("No zone was created")).toBeDefined();
    expect(
      screen.getByText(
        (text) => text.startsWith("Already there") && text.includes("2.18.198.in-addr.arpa"),
      ),
    ).toBeDefined();
    expect((await field("Name servers")).textContent).toBe("ns1.example.net");
    await user.click(await button("Create only the other 3 zones"));
    await screen.findByText("3 zones created.");
    expect(sent).toEqual([four, four.filter((name) => !name.startsWith("2."))]);
    expect(router.state.location.search).toBe("?search=.arpa");
  });

  it("finds the reverse zones that a lost answer was about", async () => {
    const { user, router } = await renderAs("admin", "/zones/new-reverse");
    const sent = watchCreations((count) =>
      count === 1 ? new Response("<html></html>", { status: 504 }) : undefined,
    );
    await fillReverse(user, "198.18.0.0/22");
    await user.click(await button("Create 4 zones"));
    await screen.findByText("It may have been done");
    await user.click(await button("Create 4 zones"));
    await screen.findByText("The 4 zones were already there.");
    expect(sent).toEqual([four, four]);
    expect(router.state.location.search).toBe("?search=.arpa");
  });

  it("does not take the zones of another block for the ones of the lost answer", async () => {
    const { user } = await renderAs("admin", "/zones/new-reverse");
    const taken = { nameservers: ["ns1.example.net."], contact: "hostmaster.example.net." };
    await api.createZones({ names: ["9.18.198.in-addr.arpa"], ...taken });
    watchCreations((count) =>
      count === 1 ? new Response("<html></html>", { status: 504 }) : undefined,
    );
    await fillReverse(user, "198.18.0.0/24");
    await user.click(await button("Create zone"));
    await screen.findByText("It may have been done");
    await user.clear(await field("Block of addresses"));
    await paste(user, await field("Block of addresses"), "198.18.9.0/24");
    await user.click(await button("Create zone"));
    await screen.findByText("Could not create the zone");
    expect(screen.queryByText("The reverse zone was already there.")).toBeNull();
  });
});

describe("a filter", () => {
  it("is in the field at once, and in the address when it stops changing", async () => {
    const { router } = await renderAs("editor", "/zones/example.net?type=A");
    const name = await screen.findByLabelText<HTMLInputElement>("Name");
    const moves = vi.fn();
    router.subscribe(moves);
    // No time passes between one letter and the next: not even a timer that is late can run.
    for (const text of ["a", "ap", "api"]) {
      fireEvent.change(name, { target: { value: text } });
      expect(name.value).toBe(text);
      await act(() => Promise.resolve());
    }
    expect(moves).not.toHaveBeenCalled();
    await waitFor(() => {
      expect(router.state.location.search).toBe("?type=A&name=api");
    });
    await screen.findByText("1 in total.");
    expect(name.value).toBe("api");
  });

  it("follows the address when somebody else changes it", async () => {
    const { user, router } = await renderAs("admin", "/zones?search=corp");
    const search = await screen.findByLabelText<HTMLInputElement>("Find a zone");
    expect(search.value).toBe("corp");
    await user.clear(search);
    await paste(user, search, "example.org");
    await waitFor(() => {
      expect(router.state.location.search).toBe("?search=example.org");
    });
    for (const text of ["corp", "example.org", ""]) {
      await act(() => router.navigate(`/zones?search=${text}`));
      expect(search.value).toBe(text);
    }
    await screen.findByRole("link", { name: "example.com" });
  });

  it("follows the address also when it goes back before the page is drawn", async () => {
    const { user, router } = await renderAs("admin", "/zones?search=corp");
    const search = await screen.findByLabelText<HTMLInputElement>("Find a zone");
    const back = vi.fn(() => router.navigate("/zones?search=corp"));
    router.subscribe(({ location }) => {
      if (location.search === "?search=example.org") void back();
    });
    await user.clear(search);
    await paste(user, search, "example.org");
    await waitFor(() => {
      expect(back).toHaveBeenCalledOnce();
    });
    await waitFor(() => {
      expect(search.value).toBe("corp");
    });
    expect(router.state.location.search).toBe("?search=corp");
  });
});

it("reads the accounts again when the answer about a new one is lost", async () => {
  const { user } = await renderAs("admin", "/users");
  await user.click(await button("New account"));
  const form = await inDialog();
  await paste(user, form.getByLabelText("User name"), "grace");
  await paste(user, form.getByLabelText("Temporary password"), "a temporary phrase");
  scenario.set({ loseNext: true });
  await user.click(form.getByRole("button", { name: "Create account" }));
  await form.findByText("It may have been done");
  // On the list, behind the form.
  await screen.findByRole("link", { name: "grace", hidden: true });
});

/** What somebody who sees only the form, as on a phone, has to know. */
describe.each([
  ["token", "/account", "New token", "Create token", "Revoke"],
  ["key", "/zones/example.net/tsig-keys", "New key", "Create key", "Delete"],
])("the form of a new %s whose answer is lost", (what, path, opener, create, remove) => {
  it.each([true, false])("says whether it is on the list: %s", async (made) => {
    const { user } = await renderAs("editor", path);
    await user.click(await button(opener));
    const form = await inDialog();
    await paste(user, form.getByLabelText("Name"), "lego");
    if (what === "token") await paste(user, form.getByLabelText("Zone names"), "example.net");
    const { transport } = transportModule;
    const spy = vi.spyOn(transportModule, "transport").mockImplementation(async (asked, init) => {
      if (init.method !== "POST") return transport(asked, init);
      if (made) await transport(asked, init);
      throw new TypeError("Failed to fetch");
    });
    await user.click(form.getByRole("button", { name: create }));
    const found = new RegExp(`^The list has the ${what} lego, created on 20`);
    const missing = `The list, read again, has no ${what} lego.`;
    const says = (text: string | RegExp) =>
      waitFor(() => {
        const texts = [...form.getByRole("alert").querySelectorAll("p")].map((p) => p.textContent);
        expect(texts).toContainEqual(typeof text === "string" ? text : expect.stringMatching(text));
      });
    await says(made ? found : missing);
    // The list itself, behind the form.
    const row = () => screen.queryByRole("button", { name: `${remove} lego`, hidden: true });
    expect(row() !== null).toBe(made);
    expect(form.getByLabelText<HTMLInputElement>("Name").value).toBe("lego");
    spy.mockRestore();
    if (made) return;

    // Somebody may look again later: what was slow may be done by then.
    scenario.set({ responses: "failing" });
    await user.click(form.getByRole("button", { name: "Read what is there now" }));
    await says(/^The list could not be read again: The server could not read its database/);
    scenario.set({ responses: "normal" });
    await user.click(form.getByRole("button", { name: "Read what is there now" }));
    await says(missing);
  });
});

describe("account", () => {
  it("creates a token, shows it once and revokes it", async () => {
    const { user } = await renderAs("editor", "/account");
    const writeText = vi.spyOn(navigator.clipboard, "writeText");
    await user.click(await button("New token"));
    let dialog = await inDialog();
    await paste(user, dialog.getByLabelText("Name"), "deploy-pipeline");
    await user.click(dialog.getByRole("button", { name: "Create token" }));
    expect(dialog.getByText("Enter at least one zone.")).toBeDefined();
    await paste(user, dialog.getByLabelText("Zone names"), "example.net");
    await user.selectOptions(dialog.getByLabelText("Role"), "editor");
    await user.click(dialog.getByLabelText("Only ACME challenges"));
    await user.type(dialog.getByLabelText("At or below the name"), "www");
    await user.click(dialog.getByRole("button", { name: "Create token" }));
    await dialog.findByText("You already have a token with this name.");
    await user.clear(dialog.getByLabelText("Name"));
    await paste(user, dialog.getByLabelText("Name"), "lego");
    await user.click(dialog.getByRole("button", { name: "Create token" }));

    dialog = within(await screen.findByRole("dialog", { name: "Token lego created" }));
    await user.click(dialog.getByRole("button", { name: "Copy token" }));
    expect(writeText).toHaveBeenCalledWith(expect.stringMatching(/^simulated-/));
    await user.click(dialog.getByRole("button", { name: "I have copied it" }));
    expect(screen.queryByText(/^simulated-/)).toBeNull();
    await waitFor(() => {
      expect(document.activeElement).toBe(screen.getByRole("button", { name: "New token" }));
    });

    await user.click(await button("Revoke lego"));
    await user.click((await inDialog()).getByRole("button", { name: "Revoke token" }));
    await waitFor(() => {
      expect(screen.queryByText("lego")).toBeNull();
    });
  });

  it("offers a viewer only reading tokens", async () => {
    const { user } = await renderAs("viewer", "/account");
    await user.click(await button("New token"));
    const roles = within((await inDialog()).getByLabelText("Role")).getAllByRole("option");
    expect(roles.map((o) => o.textContent)).toEqual(["Viewer: only reads"]);
  });
});

describe("accounts", () => {
  it("creates an account and gives it a zone", async () => {
    const { user } = await renderAs("admin", "/users");
    await user.click(await button("New account"));
    const dialog = await inDialog();
    await paste(user, dialog.getByLabelText("User name"), "Grace");
    const password = dialog.getByLabelText<HTMLInputElement>("Temporary password");
    expect(password.type).toBe("password");
    await paste(user, password, "short");
    await user.click(dialog.getByLabelText("Show the password"));
    expect(password.type).toBe("text");
    expect(password.value).toBe("short");
    await user.click(dialog.getByRole("button", { name: "Create account" }));
    await dialog.findByText("A password has from 12 to 128 characters.");
    await paste(user, dialog.getByLabelText("Temporary password"), " but now longer");
    await user.click(dialog.getByRole("button", { name: "Create account" }));

    await screen.findByRole("heading", { level: 1, name: "Account grace" });
    await user.click(await button("Give access"));
    expect(screen.getByText("Enter the name of a zone.")).toBeDefined();
    await paste(user, await field("Give access to the zone"), "nothing.example");
    await user.click(await button("Give access"));
    await screen.findByText("There is no zone with this name, or the account was deleted.");
    await user.clear(await field("Give access to the zone"));
    await paste(user, await field("Give access to the zone"), "example.net");
    await user.click(await button("Give access"));
    await user.click(await button("Make editor in example.net"));
    await user.click(await button("Make viewer in example.net"));
    await user.click(await button("Remove access to example.net"));
    expect(await screen.findByText(/This account reaches no zone yet/)).toBeDefined();
  });

  it("resets, deactivates and deletes an account", async () => {
    const { user, router } = await renderAs("admin", "/users/viewer");
    await user.click(await button("Reset password…"));
    const reset = await inDialog();
    await paste(user, reset.getByLabelText("Temporary password"), "viewer-12345678");
    await user.click(reset.getByRole("button", { name: "Reset password" }));
    await reset.findByText("The password cannot contain the user name.");
    await user.clear(reset.getByLabelText("Temporary password"));
    await paste(user, reset.getByLabelText("Temporary password"), "another phrase");
    await user.click(reset.getByRole("button", { name: "Reset password" }));
    await screen.findByText("Password of viewer reset.");
    await user.click(await button("Deactivate"));
    await button("Activate");
    await user.click(await button("Delete account…"));
    const dialog = await inDialog();
    await paste(user, dialog.getByLabelText("Type viewer to confirm"), "viewer");
    await user.click(dialog.getByRole("button", { name: "Delete account" }));
    await waitFor(() => {
      expect(router.state.location.pathname).toBe("/users");
    });
  });

  it("keeps the last administrator and shows why", async () => {
    const { user } = await renderAs("admin", "/users/admin");
    expect(screen.queryByRole("button", { name: "Deactivate" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Reset password…" })).toBeNull();
    expect((await screen.findByRole("link", { name: "change it here" })).getAttribute("href")).toBe(
      "/password",
    );
    await user.click(await field("Administrator"));
    await user.click(await button("Save"));
    expect(await screen.findByText(/This is the last active administrator/)).toBeDefined();
  });

  it("shows the current value beside what was typed when somebody else saved first", async () => {
    const { user } = await renderAs("admin", "/users/viewer");
    const email = await field("Email");
    await user.clear(email);
    await paste(user, email, "mine@example.net");
    const stored = await api.user("viewer", new AbortController().signal);
    await api.updateUser(stored, { email: "theirs@example.net" });
    await user.click(await button("Save"));
    await user.click(await button("Read the current values"));
    await screen.findByText("Current value on the server: theirs@example.net");
    expect((await field("Email")).getAttribute("value")).toBe("mine@example.net");
    await user.click(await button("Save"));
    expect(await screen.findByText("Account viewer saved.")).toBeDefined();
  });

  it("says when the account does not exist", async () => {
    await renderAs("admin", "/users/nobody");
    await screen.findByRole("heading", { level: 1, name: "Account not found" });
  });
});

describe("an action that does not work", () => {
  it.each([
    ["/zones/example.org/settings", "Delete zone…", "example.org", "Could not delete the zone"],
    ["/users/viewer", "Delete account…", "viewer", "Could not delete the account"],
    ["/servers", "Retire ns4-old", "ns4-old", "Could not retire the server"],
  ])("says which one in plain words: %s", async (path, opener, name, title) => {
    const { user } = await renderAs("admin", path);
    await user.click(await button(opener));
    const dialog = await inDialog();
    await paste(user, dialog.getByRole("textbox"), name);
    scenario.set({ responses: "failing" });
    await user.keyboard("{Enter}");
    expect(await dialog.findByText(title)).toBeDefined();
  });
});

describe("servers", () => {
  it("retires a server only after its name is typed", async () => {
    const { user } = await renderAs("admin", "/servers");
    await user.click(await button("Retire ns4-old"));
    const dialog = await inDialog();
    await user.type(dialog.getByRole("textbox"), "ns4");
    await user.click(dialog.getByRole("button", { name: "Retire server" }));
    expect(dialog.getByText("Type ns4-old exactly to continue.")).toBeDefined();
    await paste(user, dialog.getByRole("textbox"), "-old");
    await user.click(dialog.getByRole("button", { name: "Retire server" }));
    await waitFor(() => {
      expect(screen.queryByText("ns4-old")).toBeNull();
    });
  });

  it.each([
    ["isolated", /ns1 is isolated/],
    ["delayed", /ns1 is delayed/],
    ["partial", /ns1 reaches 2 of the other 3/],
    ["waiting", /still making its first copy/],
  ] as const)("warns every account when the server is %s", async (state, text) => {
    scenario.set({ server: state });
    await renderAs("viewer", "/zones");
    expect(await screen.findByText(text)).toBeDefined();
    expect(screen.queryByRole("link", { name: "See the servers" })).toBeNull();
  });
});

describe("logs", () => {
  it("turns query logging and the debug mode on and off, with a warning meanwhile", async () => {
    const { user } = await renderAs("admin", "/logs");
    await user.selectOptions(await field("Keep debug mode on for"), "72");
    await user.click(await button("Turn debug mode on"));
    expect(await screen.findByText(/Debug mode is on until/)).toBeDefined();
    await user.click(await button("Turn debug mode off"));
    await button("Turn debug mode on");
    await user.click(await button("Turn query logging on"));
    expect(await screen.findByText(/Every query to this server is being logged/)).toBeDefined();
  });

  it.each(["/logs/audit", "/logs/access"])("filters %s by account", async (path) => {
    const { user } = await renderAs("admin", path);
    await screen.findByRole("table");
    await paste(user, await field("Account"), "nobody");
    expect(await screen.findByText("Nothing was recorded for this account.")).toBeDefined();
  });
});

describe("prototype controls", () => {
  it("are what somebody opened in the notices, which does not count in their height", async () => {
    const { user, container } = await renderAs("admin", "/zones");
    const opened = () => container.querySelector(".notices [data-opened]");
    expect(opened()).toBeNull();
    await user.click(await button("Prototype controls"));
    expect(opened()).toBe((await field("State of this server")).closest("#prototype-controls"));
    await user.click(await button("Prototype controls"));
    expect(opened()).toBeNull();
  });

  it("change the server state on the page at once", async () => {
    const { user } = await renderAs("admin", "/servers");
    await user.click(await button("Prototype controls"));
    await user.selectOptions(await field("State of this server"), "isolated");
    expect(await screen.findByText(/ns1 is isolated/)).toBeDefined();
    await user.selectOptions(await field("Answers of the API"), "failing");
    expect(await screen.findByText("Could not load servers")).toBeDefined();
  });

  it("show the loading state while the answers are slow", async () => {
    await api.login("admin", simulatedPassword);
    const { user } = await renderAs("admin", "/zones");
    await screen.findByRole("table");
    act(() => {
      scenario.set({ responses: "slow" });
    });
    await user.click(screen.getByRole("link", { name: "Accounts" }));
    expect(await screen.findByText("Loading accounts…")).toBeDefined();
  });
});
