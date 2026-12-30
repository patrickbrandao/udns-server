import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import type { UserEvent } from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import type { UserChange } from "../api/types";
import * as transportModule from "../api/transport";
import { scenario } from "../mock/scenario";
import { simulatedPassword } from "../mock/state";
import { seriousViolations } from "../test/axe";
import { paste, renderAs } from "../test/render";
import { raw } from "../untrusted";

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
    ["admin", "/logs/queries"],
    ["admin", "/logs/audit"],
    ["admin", "/logs/access"],
    ["viewer", "/zones/example.net"],
    ["editor", "/zones/example.net/history"],
    ["admin", "/zones/corp.example.net/dnssec"],
    ["admin", "/zones/example.net/transfers"],
    ["viewer", "/zones/example.net/transfers"],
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
    "/zones/example.net/transfers",
    "/zones/example.net/history",
    "/zones/example.net/tsig-keys",
    "/account",
    "/users",
    "/users/editor",
    "/servers",
    "/logs",
    "/logs/queries",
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
    ["/logs/queries", "No queries were logged yet."],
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
    ["admin", "/logs/queries"],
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
  it("searches and paginates", async () => {
    const { user, router } = await renderAs("admin", "/zones");
    await user.click(await button("Next page"));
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

  it("creates secondary and catalog zones and shows kind and Disabled badges on ZonesPage", async () => {
    const { user } = await renderAs("admin", "/zones/new");
    await paste(user, await field("Zone name"), "sec-ui.example");
    await user.selectOptions(await field("Zone kind"), "secondary");
    expect(screen.queryByLabelText("Name servers")).toBeNull();
    // D-0067: POST /zones rejects TSIG keys on new zones, so NewZonePage does not render a TSIG input.
    expect(screen.queryByLabelText("Primary 1 TSIG key")).toBeNull();
    // Blank primary address rejected cleanly.
    await user.click(await button("Create zone"));
    expect(screen.getByText("Enter a primary IP address or host.")).toBeDefined();
    await paste(user, await field("Primary 1 address"), "192.0.2.10:5353");
    await user.selectOptions(await field("Primary 1 transport"), "dot");
    await user.selectOptions(await field("ZONEMD validation"), "warn");
    await user.click(await button("Create zone"));
    await screen.findByRole("heading", { level: 1, name: "sec-ui.example Records" });

    // Create a catalog producer zone and disable example.org.
    await api.createZones({
      names: ["cat-ui.example"],
      kind: "catalog",
      nameservers: ["ns1.example.net."],
      contact: "hostmaster.example.net.",
    });
    const org = await api.zone("example.org", new AbortController().signal);
    await api.setZoneOptions(org, { disabled: true });

    await user.click(screen.getByRole("link", { name: "Zones" }));
    await paste(user, await field("Find a zone"), "sec-ui.example");
    expect(await screen.findByText("Secondary")).toBeDefined();
    await user.clear(await field("Find a zone"));
    await paste(user, await field("Find a zone"), "cat-ui.example");
    expect(await screen.findByText("Catalog")).toBeDefined();
    await user.clear(await field("Find a zone"));
    await paste(user, await field("Find a zone"), "example.org");
    expect(await screen.findByText("Disabled")).toBeDefined();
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
    await screen.findByText("Showing 1–1 of 1 record set.");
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

  it.each([
    ["viewer", ["Viewer: only reads"]],
    ["editor", ["Viewer: only reads", "Editor: changes records"]],
    [
      "admin",
      [
        "Viewer: only reads",
        "Editor: changes records",
        "Zone administrator: manages zone settings",
        "Administrator: everything",
      ],
    ],
  ] as const)("offers the %s only the roles that a token of theirs may have", async (who, want) => {
    const { user } = await renderAs(who, "/account");
    await user.click(await button("New token"));
    const role = (await inDialog()).getByLabelText("Role");
    await waitFor(() => {
      expect(
        within(role)
          .getAllByRole("option")
          .map((o) => o.textContent),
      ).toEqual(want);
    });
  });

  it("creates the token with the zones and the expiration that were typed", async () => {
    vi.stubEnv("TZ", "Asia/Tokyo");
    const { user } = await renderAs("editor", "/account");
    const { transport } = transportModule;
    const sent: unknown[] = [];
    vi.spyOn(transportModule, "transport").mockImplementation((path, init) => {
      if (init.method === "POST") sent.push(JSON.parse(init.body as string));
      return transport(path, init);
    });
    const create = async (
      name: string,
      fill: (form: Awaited<ReturnType<typeof inDialog>>) => Promise<void>,
    ) => {
      await user.click(await button("New token"));
      const form = await inDialog();
      await paste(user, form.getByLabelText("Name"), name);
      await fill(form);
      await user.click(form.getByRole("button", { name: "Create token" }));
      const shown = within(await screen.findByRole("dialog", { name: `Token ${name} created` }));
      await user.click(shown.getByRole("button", { name: "I have copied it" }));
    };
    await create("some", async (form) => {
      await paste(user, form.getByLabelText("Zone names"), "example.net, shop.example.com");
      fireEvent.change(form.getByLabelText("Expires"), { target: { value: "2031-02-03" } });
    });
    await create("all", async (form) => {
      await user.click(form.getByLabelText("All of yours"));
    });
    const token = { role: "viewer", acme_only: false, acme_name: null };
    expect(sent).toEqual([
      {
        ...token,
        name: "some",
        zones: ["example.net", "shop.example.com"],
        // The end of that day where the browser is.
        expires_at: "2031-02-03T14:59:59.000Z",
      },
      { ...token, name: "all", zones: null, expires_at: null },
    ]);
    const tokenRow = within((await button("Revoke some")).closest("tr") as HTMLElement);
    expect(tokenRow.getByText("shop.example.com", { exact: false })).toBeDefined();
    expect(tokenRow.getByText(/2031-02-03 23:59:59/)).toBeDefined();

    // Date input enforces max="9999-12-31" and rejects invalid 5-digit years.
    await user.click(await button("New token"));
    const form = await inDialog();
    const expiry = form.getByLabelText<HTMLInputElement>("Expires");
    expect(expiry.getAttribute("max")).toBe("9999-12-31");
    await paste(user, form.getByLabelText("Name"), "bad-date");
    await paste(user, form.getByLabelText("Zone names"), "example.net");
    fireEvent.change(expiry, { target: { value: "0999-01-01" } });
    await user.click(form.getByRole("button", { name: "Create token" }));
    expect(form.getByText("Enter a valid date with a 4-digit year (1000–9999).")).toBeDefined();
  });

  it("shows granular F11 rules on editor and viewer tokens", async () => {
    await api.login("editor", simulatedPassword);
    await api.createToken({
      name: "ddns-edit",
      role: "editor",
      zones: ["example.net"],
      acme_only: false,
      acme_name: null,
      rules: [
        { pattern: "home.example.net", types: ["A", "AAAA"] },
        { pattern: "*.dyn.example.net", types: ["TXT"] },
      ],
      expires_at: null,
    });
    await api.createToken({
      name: "ddns-view",
      role: "viewer",
      zones: ["example.net"],
      acme_only: false,
      acme_name: null,
      rules: [{ pattern: "*.dyn.example.net", types: ["A"] }],
      expires_at: null,
    });
    await api.createToken({
      name: "plain-view",
      role: "viewer",
      zones: ["example.net"],
      acme_only: false,
      acme_name: null,
      expires_at: null,
    });

    const { container } = await renderAs("editor", "/account");
    const editRow = within((await button("Revoke ddns-edit")).closest("tr") as HTMLElement);
    expect(editRow.getByText(/Rules:/)).toBeDefined();
    expect(editRow.getByText("home.example.net")).toBeDefined();
    expect(editRow.getByText(/\(A, AAAA\)/)).toBeDefined();
    expect(editRow.getByText("*.dyn.example.net")).toBeDefined();
    expect(editRow.getByText(/\(TXT\)/)).toBeDefined();

    const viewRulesRow = within((await button("Revoke ddns-view")).closest("tr") as HTMLElement);
    expect(viewRulesRow.getByText(/Nothing, only reads rules:/)).toBeDefined();
    expect(viewRulesRow.getByText("*.dyn.example.net")).toBeDefined();
    expect(viewRulesRow.getByText(/\(A\)/)).toBeDefined();

    const plainViewRow = within((await button("Revoke plain-view")).closest("tr") as HTMLElement);
    expect(plainViewRow.getByText("Nothing, only reads")).toBeDefined();
    expect(await seriousViolations(container)).toEqual([]);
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
    // Only when the account is there can a button be missing.
    expect((await screen.findByRole("link", { name: "change it here" })).getAttribute("href")).toBe(
      "/password",
    );
    for (const name of ["Deactivate", "Reset password…", "Delete account…"]) {
      expect(screen.queryByRole("button", { name })).toBeNull();
    }
    await user.click(await field("Administrator"));
    await user.click(await button("Save"));
    expect(await screen.findByText(/This is the last active administrator/)).toBeDefined();
  });

  const { signal } = new AbortController();
  /** What another administrator does meanwhile. */
  const meanwhile = async (username: string, change: UserChange) => {
    await api.updateUser(await api.user(username, signal), change);
  };
  /** What the changes of accounts send. */
  const watchUpdates = () => {
    const { transport } = transportModule;
    const sent: unknown[] = [];
    vi.spyOn(transportModule, "transport").mockImplementation((path, init) => {
      if (init.method === "PATCH") sent.push(JSON.parse(init.body as string));
      return transport(path, init);
    });
    return sent;
  };
  const retype = async (user: UserEvent, name: string, text: string) => {
    const input = await field(name);
    await user.clear(input);
    await paste(user, input, text);
  };
  const isTicked = async (name: string) => ((await field(name)) as HTMLInputElement).checked;

  it("shows the current value beside what was typed when somebody else saved first", async () => {
    const { user } = await renderAs("admin", "/users/viewer");
    await retype(user, "Email", "mine@example.net");
    await meanwhile("viewer", { email: "theirs@example.net" });
    await user.click(await button("Save"));
    // At once: the refusal brings it.
    await screen.findByText("Nothing was saved: somebody changed this account");
    expect(screen.getByText("Current value on the server: theirs@example.net")).toBeDefined();
    expect((await field("Email")).getAttribute("value")).toBe("mine@example.net");
    await user.click(await button("Save"));
    expect(await screen.findByText("Account viewer saved.")).toBeDefined();
    expect((await api.user("viewer", signal)).email).toBe("mine@example.net");
  });

  it("offers to read the account again when the refusal does not bring it", async () => {
    const { user } = await renderAs("admin", "/users/viewer");
    await retype(user, "Email", "mine@example.net");
    await meanwhile("viewer", { email: "theirs@example.net" });
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      const response = await transport(path, init);
      if (response.status !== 412) return response;
      const body = (await response.json()) as Record<string, unknown>;
      return Response.json({ ...body, current: undefined }, { status: 412 });
    });
    await user.click(await button("Save"));
    await user.click(await button("Read the current values"));
    await screen.findByText("Current value on the server: theirs@example.net");
    expect((await field("Email")).getAttribute("value")).toBe("mine@example.net");
    await user.click(await button("Save"));
    await screen.findByText("Account viewer saved.");
  });

  it("does not give back the role that another administrator took away", async () => {
    await api.login("admin", simulatedPassword);
    await meanwhile("editor", { administrator: true });
    const { user } = await renderAs("admin", "/users/editor");
    expect(await isTicked("Administrator")).toBe(true);
    await retype(user, "Email", "mine@example.net");
    await meanwhile("editor", { administrator: false });
    const sent = watchUpdates();
    await user.click(await button("Save"));
    await screen.findByText("Nothing was saved: somebody changed this account");
    expect(await isTicked("Administrator")).toBe(false);
    await user.click(await button("Save"));
    await screen.findByText("Account editor saved.");
    expect(sent).toEqual([{ email: "mine@example.net" }, { email: "mine@example.net" }]);
    expect((await api.user("editor", signal)).administrator).toBe(false);
  });

  it("sends only what was changed, and nothing when there is nothing", async () => {
    const { user } = await renderAs("admin", "/users/editor");
    const sent = watchUpdates();
    await user.click(await button("Save"));
    await screen.findByText("There is nothing to save: no field is different.");
    await user.click(await field("Administrator"));
    await user.click(await button("Save"));
    await screen.findByText("Account editor saved.");
    await user.clear(await field("Email"));
    await user.click(await button("Save"));
    await waitFor(() => {
      expect(sent).toEqual([{ administrator: true }, { email: null }]);
    });
  });

  it("keeps what is typed while the account is being saved, also what goes back", async () => {
    const { user } = await renderAs("admin", "/users/editor");
    const { transport } = transportModule;
    let release = (): void => undefined;
    const spy = vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      const response = await transport(path, init);
      if (init.method === "PATCH") {
        await new Promise<void>((resolve) => {
          release = resolve;
        });
      }
      return response;
    });
    await user.click(await field("Administrator"));
    await user.click(await button("Save"));
    await waitFor(async () => {
      expect((await api.user("editor", signal)).administrator).toBe(true);
    });
    await user.click(await field("Administrator"));
    spy.mockRestore();
    release();
    await screen.findByText("Account editor saved.");
    expect(await isTicked("Administrator")).toBe(false);
    await user.click(await button("Save"));
    await waitFor(async () => {
      expect((await api.user("editor", signal)).administrator).toBe(false);
    });
  });

  it("says that there is nothing left to save when somebody else did the same", async () => {
    const { user } = await renderAs("admin", "/users/viewer");
    await retype(user, "Email", "same@example.net");
    await meanwhile("viewer", { email: "same@example.net" });
    await user.click(await button("Save"));
    await screen.findByText("Account viewer already has these values.");
    expect(screen.queryByRole("alert")).toBeNull();
  });

  const stale = "This page shows it as it was. Read it before you try again.";

  it("reads the account again when it cannot be deactivated because it changed", async () => {
    const { user } = await renderAs("admin", "/users/viewer");
    await button("Deactivate");
    await meanwhile("viewer", { email: "theirs@example.net" });
    await user.click(await button("Deactivate"));
    await screen.findByText(stale);
    await user.click(await button("Read what is there now"));
    await waitFor(async () => {
      expect((await field("Email")).getAttribute("value")).toBe("theirs@example.net");
    });
    expect(screen.queryByRole("alert")).toBeNull();
    await user.click(await button("Deactivate"));
    await button("Activate");
  });

  it("reads the account again when it was deleted", async () => {
    const { user } = await renderAs("admin", "/users/viewer");
    await button("Deactivate");
    await api.deleteUser(await api.user("viewer", signal));
    await user.click(await button("Deactivate"));
    await user.click(await button("Read what is there now"));
    await screen.findByRole("heading", { level: 1, name: "Account not found" });
  });

  it.each([
    ["Make viewer in example.net", "Make editor in example.net", "Could not change the access"],
    ["Remove access to example.net", "Remove access to example.net", "Could not remove the access"],
  ])("reads the zones again when a change is refused: %s", async (action, after, title) => {
    const { user } = await renderAs("admin", "/users/editor");
    await button(action);
    const { items } = await api.permissions("editor", null, signal);
    const current = items.find(({ zone }) => raw(zone) === raw("example.net"));
    if (current === undefined) throw new Error("no permission");
    await api.setPermission("editor", "example.net", "viewer", current);
    await user.click(await button(action));
    await screen.findByText(title);
    await user.click(await button("Read what is there now"));
    await waitFor(() => {
      expect(screen.queryByRole("alert")).toBeNull();
    });
    await button("Make editor in example.net");
    await user.click(await button(after));
    await waitFor(async () => {
      const left = (await api.permissions("editor", null, signal)).items.find(
        ({ zone }) => raw(zone) === raw("example.net"),
      );
      expect(left?.role).toBe(after.startsWith("Make") ? "editor" : undefined);
    });
  });

  it("gives another password to an account that changed, without closing the form", async () => {
    const { user } = await renderAs("admin", "/users/viewer");
    await user.click(await button("Reset password…"));
    const reset = await inDialog();
    await paste(user, reset.getByLabelText("Temporary password"), "a temporary phrase");
    await meanwhile("viewer", { email: "theirs@example.net" });
    await user.click(reset.getByRole("button", { name: "Reset password" }));
    await reset.findByText("Could not reset the password");
    await user.click(reset.getByRole("button", { name: "Read what is there now" }));
    await waitFor(() => {
      expect(document.querySelector<HTMLInputElement>('input[type="email"]')?.value).toBe(
        "theirs@example.net",
      );
    });
    await user.click(reset.getByRole("button", { name: "Reset password" }));
    await screen.findByText("Password of viewer reset.");
  });

  it("offers no reading after a reset without an answer, which the old version protects", async () => {
    const { user } = await renderAs("admin", "/users/viewer");
    await user.click(await button("Reset password…"));
    const reset = await inDialog();
    await paste(user, reset.getByLabelText("Temporary password"), "a temporary phrase");
    scenario.set({ loseNext: true });
    const again = reset.getByRole("button", { name: "Reset password" });
    await user.click(again);
    await reset.findByText(/the password is the one you typed/);
    expect(reset.queryByRole("button", { name: "Read what is there now" })).toBeNull();
    await user.click(again);
    await waitFor(() => {
      expect(again.hasAttribute("data-pending")).toBe(false);
    });
    // It was done once only.
    expect(screen.queryByText("Password of viewer reset.")).toBeNull();
    expect(reset.queryByRole("button", { name: "Read what is there now" })).toBeNull();
  });

  it("still saves what goes back to the old value after an attempt without an answer", async () => {
    const { user } = await renderAs("admin", "/users/viewer");
    const before = (await field("Email")).getAttribute("value") ?? "";
    await retype(user, "Email", "lost@example.net");
    scenario.set({ loseNext: true });
    await user.click(await button("Save"));
    await screen.findByText(/What you typed is kept/);
    expect((await api.user("viewer", signal)).email).toBe("lost@example.net");
    await user.clear(await field("Email"));
    if (before !== "") await paste(user, await field("Email"), before);
    await user.click(await button("Save"));
    await screen.findByText("Nothing was saved now: this account changed after you read it");
    await user.click(await button("Save"));
    await screen.findByText("Account viewer saved.");
    expect((await api.user("viewer", signal)).email ?? "").toBe(before);
  });

  it("does not take a reading from before a lost answer for what became of it", async () => {
    const { user } = await renderAs("admin", "/users/viewer");
    const before = (await field("Email")).getAttribute("value") ?? "";
    await meanwhile("viewer", { administrator: true });
    await user.click(await button("Deactivate"));
    await screen.findByText(stale);
    const { transport } = transportModule;
    let release = (): void => undefined;
    const arrived = vi.fn();
    const spy = vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      const answer = await transport(path, init);
      if (init.method === "PATCH") throw new TypeError("Failed to fetch");
      if (init.method === "GET" && path.endsWith("/users/viewer")) {
        await new Promise<void>((resolve) => {
          release = resolve;
        });
        setTimeout(arrived);
      }
      return answer;
    });
    await user.click(await button("Read what is there now"));
    await retype(user, "Email", "lost@example.net");
    await user.click(await button("Save"));
    await screen.findByText(/What you typed is kept/);
    await act(async () => {
      release();
      await vi.waitFor(() => {
        expect(arrived).toHaveBeenCalled();
      });
    });
    spy.mockRestore();
    await user.clear(await field("Email"));
    if (before !== "") await paste(user, await field("Email"), before);
    const sent = watchUpdates();
    await user.click(await button("Save"));
    await waitFor(() => {
      expect(sent).toEqual([{ email: before === "" ? null : before }]);
    });
  });

  it("has nothing to save when what was refused goes back to the old value", async () => {
    const { user } = await renderAs("admin", "/users/viewer");
    const before = (await field("Email")).getAttribute("value") ?? "";
    const sent = watchUpdates();
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) =>
      init.method === "PATCH"
        ? Response.json(
            {
              type: "about:blank",
              title: "Unprocessable Entity",
              status: 422,
              code: "invalid_request",
            },
            { status: 422, headers: { "Content-Type": "application/problem+json" } },
          )
        : transport(path, init),
    );
    await retype(user, "Email", "refused@example.net");
    await user.click(await button("Save"));
    await screen.findByText("Could not save the account");
    await user.clear(await field("Email"));
    if (before !== "") await paste(user, await field("Email"), before);
    await user.click(await button("Save"));
    await screen.findByText("There is nothing to save: no field is different.");
    expect(sent).toEqual([]);
  });

  it("shows what was saved, and not what was read before it and came later", async () => {
    const { user } = await renderAs("admin", "/users/viewer");
    await button("Deactivate");
    await meanwhile("viewer", { email: "theirs@example.net" });
    await user.click(await button("Deactivate"));
    await screen.findByText(stale);
    // The page reads it, and the answer takes long.
    const { transport } = transportModule;
    let release = (): void => undefined;
    const arrived = vi.fn();
    const spy = vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      const answer = await transport(path, init);
      if (init.method === "GET" && path.endsWith("/users/viewer")) {
        await new Promise<void>((resolve) => {
          release = resolve;
        });
        setTimeout(arrived);
      }
      return answer;
    });
    await user.click(await button("Read what is there now"));
    await retype(user, "Email", "mine@example.net");
    await user.click(await button("Save"));
    await screen.findByText("Nothing was saved: somebody changed this account");
    await user.click(await button("Save"));
    await screen.findByText("Account viewer saved.");
    await act(async () => {
      release();
      await vi.waitFor(() => {
        expect(arrived).toHaveBeenCalled();
      });
    });
    spy.mockRestore();
    expect((await field("Email")).getAttribute("value")).toBe("mine@example.net");
    expect(screen.queryByText(/Current value on the server/)).toBeNull();
    await user.click(await button("Deactivate"));
    await button("Activate");
  });

  it("keeps the zone that is typed while another one is being given", async () => {
    const { user } = await renderAs("admin", "/users/viewer");
    await paste(user, await field("Give access to the zone"), "shop.example.com");
    const { transport } = transportModule;
    let release = (): void => undefined;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      const response = await transport(path, init);
      if (init.method === "PUT") {
        await new Promise<void>((resolve) => {
          release = resolve;
        });
      }
      return response;
    });
    await user.click(await button("Give access"));
    await waitFor(async () => {
      expect(
        (await api.permissions("viewer", null, signal)).items.map((p) => raw(p.zone)),
      ).toContain("shop.example.com");
    });
    await retype(user, "Give access to the zone", "example.org");
    release();
    await button("Remove access to shop.example.com");
    expect((await field("Give access to the zone")).getAttribute("value")).toBe("example.org");
  });

  it("stops offering what is of administrators to who leaves the role", async () => {
    await api.login("admin", simulatedPassword);
    await meanwhile("editor", { administrator: true });
    const { user, router } = await renderAs("admin", "/users/admin");
    await user.click(await field("Administrator"));
    await user.click(await button("Save"));
    await screen.findByRole("heading", { level: 1, name: "Your account" });
    expect(await screen.findByText("You are not an administrator anymore.")).toBeDefined();
    expect(router.state.location.pathname).toBe("/account");
    expect(screen.getByText("by zone")).toBeDefined();
    for (const name of ["Accounts", "Servers", "Logs"]) {
      expect(screen.queryByRole("link", { name })).toBeNull();
    }
  });

  it("stops offering it also to who lost the role to somebody else", async () => {
    await api.login("admin", simulatedPassword);
    await meanwhile("editor", { administrator: true });
    const { user } = await renderAs("admin", "/users");
    await screen.findByRole("link", { name: "editor" });
    await meanwhile("admin", { administrator: false });
    await user.click(screen.getByRole("link", { name: "editor" }));
    await screen.findByRole("heading", { level: 1, name: "Page not found" });
    expect(screen.queryByRole("link", { name: "Accounts" })).toBeNull();
  });

  it("shows the own email in the account as soon as it is saved", async () => {
    const { user } = await renderAs("admin", "/users/admin");
    await retype(user, "Email", "me@example.net");
    await user.click(await button("Save"));
    await screen.findByText("Account admin saved.");
    await user.click(screen.getByRole("link", { name: "Your account, admin" }));
    expect(await screen.findByText("me@example.net")).toBeDefined();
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
  it("retires a server only after its name is typed, and advises rotating the group secret", async () => {
    const { user } = await renderAs("admin", "/servers");
    await screen.findByText(/As seen by/);
    // The answering server (self: true) must never offer a Retire button.
    expect(screen.queryByRole("button", { name: /Retire ns1/ })).toBeNull();
    await user.click(await button("Retire ns4-old"));
    const dialog = await inDialog();
    expect(dialog.getByText("It still knows the secret of the group")).toBeDefined();
    expect(dialog.getByText("udns-server group secret")).toBeDefined();
    await user.type(dialog.getByRole("textbox"), "ns4");
    await user.click(dialog.getByRole("button", { name: "Retire server" }));
    expect(dialog.getByText("Type ns4-old exactly to continue.")).toBeDefined();
    await paste(user, dialog.getByRole("textbox"), "-old");
    await user.click(dialog.getByRole("button", { name: "Retire server" }));
    await waitFor(() => {
      expect(screen.queryByText("ns4-old")).toBeNull();
    });
  });

  it("handles 412 version_conflict and 409 own_server when retiring a server", async () => {
    const { user } = await renderAs("admin", "/servers");
    await button("Retire ns4-old");
    const { transport } = transportModule;
    let deletes = 0;
    let reloads = 0;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      if (path === "/api/v1/servers" && (init.method ?? "GET") === "GET") {
        reloads += 1;
        return transport(path, init);
      }
      if (init.method === "DELETE" && path.startsWith("/api/v1/servers/")) {
        deletes += 1;
        if (deletes === 1) {
          const list = (await (await transport("/api/v1/servers", { method: "GET" })).json()) as {
            items: Record<string, unknown>[];
          };
          const current = list.items.find((s) => s.name === "ns4-old");
          return Response.json(
            {
              type: "about:blank",
              title: "Precondition Failed",
              status: 412,
              code: "version_conflict",
              detail: "The server changed after it was read.",
              current,
            },
            { status: 412, headers: { "Content-Type": "application/problem+json" } },
          );
        }
        return Response.json(
          {
            type: "about:blank",
            title: "Conflict",
            status: 409,
            code: "own_server",
            detail: "A server does not remove itself. Use another one.",
          },
          { status: 409, headers: { "Content-Type": "application/problem+json" } },
        );
      }
      return transport(path, init);
    });

    // 412 version_conflict shows stale guidance and reloads the list on close.
    await user.click(await button("Retire ns4-old"));
    let dialog = await inDialog();
    await paste(user, dialog.getByRole("textbox"), "ns4-old");
    await user.click(dialog.getByRole("button", { name: "Retire server" }));
    await dialog.findByText("The server changed after it was read.");
    expect(dialog.getByText("Close this to see what is there now.")).toBeDefined();
    await user.click(dialog.getByRole("button", { name: "Cancel" }));
    await waitFor(() => {
      expect(reloads).toBe(1);
    });

    // 409 own_server displays the conflict detail cleanly and reloads on close.
    await user.click(await button("Retire ns4-old"));
    dialog = await inDialog();
    await paste(user, dialog.getByRole("textbox"), "ns4-old");
    await user.click(dialog.getByRole("button", { name: "Retire server" }));
    await dialog.findByText("A server does not remove itself. Use another one.");
    await user.click(dialog.getByRole("button", { name: "Cancel" }));
    await waitFor(() => {
      expect(reloads).toBe(2);
    });
  });

  it("shows fallbacks when a server has no addresses or software version", async () => {
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation((path, init) =>
      path === "/api/v1/servers" && (init.method ?? "GET") === "GET"
        ? Promise.resolve(
            Response.json({
              items: [
                {
                  id: "0000000000000001",
                  name: "ns-solo",
                  self: true,
                  state: "synchronized",
                  addresses: [],
                  software: "",
                  connected: true,
                  since: "2026-12-13T10:00:00Z",
                  last_confirmed_at: null,
                  pending_batches: 0,
                  lag_ms: null,
                  warnings: [],
                  version: "019c14182c00000000a1b2c3d4e5f607",
                },
              ],
              next_cursor: null,
            }),
          )
        : transport(path, init),
    );
    await renderAs("admin", "/servers");
    await screen.findByText("ns-solo");
    expect(screen.getByText("None")).toBeDefined();
    expect(screen.getByText("Unknown")).toBeDefined();
    expect(screen.queryByRole("button", { name: /Retire/ })).toBeNull();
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
    expect(screen.getByText(/recording DNS and API requests with IP addresses/)).toBeDefined();
    await user.click(await button("Turn debug mode off"));
    await button("Turn debug mode on");
    await user.click(await button("Turn query logging on"));
    expect(await screen.findByText(/Every query to this server is being logged/)).toBeDefined();
    expect(screen.getByText(/with the address of who asks/)).toBeDefined();
    await user.click(await button("Turn query logging off"));
    await button("Turn query logging on");
  });

  it("reads the debug mode again when somebody else changed it first", async () => {
    const { user } = await renderAs("admin", "/logs");
    await button("Turn debug mode on");
    const { signal } = new AbortController();
    const current = await api.serverSwitch("debug", signal);
    await api.setServerSwitch("debug", current, { enabled: true, hours: 4 });
    await user.click(await button("Turn debug mode on"));
    await screen.findByText("Could not change debug mode");
    await user.click(await button("Read what is there now"));
    await button("Turn debug mode off");
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("pages and filters logged queries, including IPv6, missing zone and duration formatting", async () => {
    const { user, container } = await renderAs("admin", "/logs/queries");
    await screen.findByRole("table", { name: "Logged queries" });
    expect(screen.getByText("First 100 shown.")).toBeDefined();
    expect(screen.getAllByText(/\[2001:db8:4::9\]:\d+/).length).toBeGreaterThan(0);
    expect(screen.getAllByText("None").length).toBeGreaterThan(0);
    expect(screen.getAllByText("1.3 ms").length).toBeGreaterThan(0);
    expect(screen.getAllByText("41 µs").length).toBeGreaterThan(0);
    await user.click(await button("Load more"));
    expect(await screen.findByText("120 in total.")).toBeDefined();

    await paste(user, await field("Zone"), "shop.example.com");
    await screen.findByText("40 in total.");
    expect(screen.queryByText("www.example.net")).toBeNull();
    expect(await seriousViolations(container)).toEqual([]);

    await user.clear(await field("Zone"));
    await paste(user, await field("Zone"), "empty.example");
    expect(await screen.findByText("No queries were logged for this zone.")).toBeDefined();

    await user.clear(await field("Zone"));
    await paste(user, await field("Zone"), "bad..zone");
    expect(await screen.findByText("Could not load the query log")).toBeDefined();
    expect(screen.getByText("zone must be a valid DNS name.")).toBeDefined();
  });

  it("explains 409 log_unavailable clearly and recovers when files become available", async () => {
    scenario.set({ queryLogUnavailable: true });
    const { user, container } = await renderAs("admin", "/logs/queries");
    expect(await screen.findByText("Query log cannot be read here")).toBeDefined();
    expect(
      screen.getByText(
        "The queries are not logged to a file of this server, so the API cannot read them.",
      ),
    ).toBeDefined();
    expect(screen.getByText(/syslog or standard output/)).toBeDefined();
    expect(await seriousViolations(container)).toEqual([]);

    scenario.set({ queryLogUnavailable: false });
    await user.click(await button("Try again"));
    await screen.findByRole("table", { name: "Logged queries" });
    expect(screen.queryByText("Query log cannot be read here")).toBeNull();
  });

  it("exports logged queries as NDJSON and CSV with validation and error handling", async () => {
    const createObjectURL = vi.fn(() => "blob:mock-export");
    const revokeObjectURL = vi.fn();
    Object.defineProperty(URL, "createObjectURL", { value: createObjectURL, configurable: true });
    Object.defineProperty(URL, "revokeObjectURL", { value: revokeObjectURL, configurable: true });
    const clickSpy = vi
      .spyOn(HTMLAnchorElement.prototype, "click")
      .mockImplementation(() => undefined);
    const scheduledRevokes: (() => void)[] = [];
    const realSetTimeout = window.setTimeout.bind(window);
    const timeoutSpy = vi.spyOn(window, "setTimeout").mockImplementation(((
      cb: TimerHandler,
      delay?: number,
      ...args: unknown[]
    ) => {
      if (delay === 1000 && typeof cb === "function") {
        scheduledRevokes.push(() => {
          (cb as () => void)();
        });
        return 0 as unknown as ReturnType<typeof window.setTimeout>;
      }
      return realSetTimeout(cb, delay, ...args);
    }) as typeof window.setTimeout);

    try {
      const { user, container } = await renderAs("admin", "/logs/queries");
      await screen.findByRole("table", { name: "Logged queries" });

      // Client-side validation rejects invalid limit and since.
      await user.clear(await field("Limit"));
      await paste(user, await field("Limit"), "5000");
      await paste(user, await field("Since (UTC)"), "not-a-timestamp");
      await user.click(await button("Export queries"));
      expect(screen.getByText("Enter a whole number from 1 to 1000.")).toBeDefined();
      expect(screen.getByText(/Enter an RFC 3339 timestamp/)).toBeDefined();

      // Valid NDJSON export defers URL.revokeObjectURL by 1000ms.
      await user.clear(await field("Limit"));
      await paste(user, await field("Limit"), "20");
      await user.clear(await field("Since (UTC)"));
      await user.selectOptions(await field("Transport"), "udp");
      await user.click(await button("Export queries"));
      expect(await screen.findByText("Query log exported as NDJSON.")).toBeDefined();
      expect(createObjectURL).toHaveBeenCalledTimes(1);
      expect(revokeObjectURL).not.toHaveBeenCalled();
      expect(scheduledRevokes).toHaveLength(1);
      scheduledRevokes[0]?.();
      expect(revokeObjectURL).toHaveBeenCalledWith("blob:mock-export");
      expect(clickSpy).toHaveBeenCalledTimes(1);

      // Valid CSV export.
      await user.selectOptions(await field("Format"), "csv");
      await user.click(await button("Export queries"));
      expect(await screen.findByText("Query log exported as CSV.")).toBeDefined();
      expect(createObjectURL).toHaveBeenCalledTimes(2);
      expect(scheduledRevokes).toHaveLength(2);
      expect(await seriousViolations(container)).toEqual([]);

      // API failure renders ActionError cleanly.
      scenario.set({ responses: "failing" });
      await user.click(await button("Export queries"));
      expect(await screen.findByText("Could not export query log")).toBeDefined();
    } finally {
      timeoutSpy.mockRestore();
      clickSpy.mockRestore();
    }
  });

  it("pages access log and filters audit and access by account", async () => {
    const { user } = await renderAs("admin", "/logs/access");
    await screen.findByRole("table", { name: "Access log" });
    expect(screen.getByText("First 100 shown.")).toBeDefined();
    await user.click(await button("Load more"));
    expect(await screen.findByText("130 in total.")).toBeDefined();
    await paste(user, await field("Account"), "nobody");
    expect(await screen.findByText("Nothing was recorded for this account.")).toBeDefined();
  });

  it.each(["/logs/audit", "/logs/access"])("filters %s by account", async (path) => {
    const { user } = await renderAs("admin", path);
    await screen.findByRole("table");
    await paste(user, await field("Account"), "nobody");
    expect(await screen.findByText("Nothing was recorded for this account.")).toBeDefined();
  });

  it.each(["editor", "viewer"] as const)(
    "hides Logs from navigation and refuses all /logs routes for %s",
    async (username) => {
      for (const path of ["/logs", "/logs/queries", "/logs/audit", "/logs/access"]) {
        const { unmount } = await renderAs(username, path);
        await screen.findByRole("heading", { level: 1, name: "Page not found" });
        expect(screen.queryByRole("link", { name: "Logs" })).toBeNull();
        unmount();
      }
    },
  );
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
