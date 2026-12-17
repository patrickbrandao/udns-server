import { screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import * as transportModule from "./api/transport";
import { simulatedPassword } from "./mock/state";
import { paste, renderAs, renderAt } from "./test/render";

/** Successes that are not what the pages asked for. */
const malformed: [string, () => Response][] = [
  ["null", () => Response.json(null)],
  ["{}", () => Response.json({})],
  ['{"items":null}', () => Response.json({ items: null })],
  ["an item that is not one", () => Response.json({ items: ["x"], next_cursor: null })],
  ["an empty item", () => Response.json({ items: [{}], next_cursor: null })],
  ["nothing (204)", () => new Response(null, { status: 204 })],
];

/** Answers like this to the requests that match, and as usual to the others. */
function answer(matches: (path: string, method: string) => boolean, make: () => Response) {
  const { transport } = transportModule;
  return vi
    .spyOn(transportModule, "transport")
    .mockImplementation((path, init) =>
      matches(path.replace("/api/v1", ""), init.method ?? "GET")
        ? Promise.resolve(make())
        : transport(path, init),
    );
}

const unreadable = /What answered is not the API of this server/;
const unknown = /What you asked may have been done, or not/;
const button = (name: string | RegExp) => screen.findByRole("button", { name });

/** The page is still inside the frame of the interface. */
function expectFrame() {
  expect(screen.getByRole("navigation", { name: "Main" })).toBeDefined();
  expect(screen.getByRole("link", { name: "Sign out" })).toBeDefined();
  expect(screen.queryByText("Something went wrong")).toBeNull();
}

describe.each(malformed)("an answer that is not what was asked for, %s,", (_, make) => {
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
    "/logs/queries",
    "/logs/audit",
    "/logs/access",
  ])("is explained in the page: %s", async (path) => {
    answer((asked) => !["/session", "/me", "/status"].includes(asked), make);
    await renderAs("admin", path);
    expect((await screen.findAllByText(unreadable)).length).toBeGreaterThan(0);
    expectFrame();
  });

  it("is explained in a section of a zone that could be read", async () => {
    answer((asked) => /^\/zones\/[^/]+\//.test(asked), make);
    await renderAs("admin", "/zones/example.net/dnssec");
    await screen.findByText(unreadable);
    expect(screen.getByRole("heading", { level: 1, name: "example.net DNSSEC" })).toBeDefined();
    expectFrame();
  });

  it("does not hide the page when it is the state of the server", async () => {
    answer((asked) => asked === "/status", make);
    await renderAs("admin", "/zones");
    await screen.findByText(/The server could not tell its state/);
    await screen.findByRole("link", { name: "example.net" });
    expectFrame();
  });

  it("is not taken for an account", async () => {
    answer((asked) => asked === "/me", make);
    const { user } = renderAt("/zones");
    expect((await screen.findByRole("alert")).textContent).toMatch(unreadable);
    vi.restoreAllMocks();
    await user.click(await button("Try again"));
    await screen.findByRole("heading", { level: 1, name: "Sign in" });
  });

  it("keeps what was typed in a page", async () => {
    const { user } = await renderAs("admin", "/zones/new");
    const texts = { "Zone name": "kept.example", "Name servers": "ns1.x", Contact: "a@x.example" };
    for (const [label, text] of Object.entries(texts)) {
      await paste(user, await screen.findByLabelText(label), text);
    }
    answer((_path, method) => method === "POST", make);
    await user.click(await button("Create zone"));
    await screen.findByText(unknown);
    expect(screen.getByText("It may have been done")).toBeDefined();
    expect(screen.queryByText("Could not create the zone")).toBeNull();
    for (const [label, text] of Object.entries(texts)) {
      expect(screen.getByLabelText<HTMLInputElement>(label).value).toBe(text);
    }
    expectFrame();
  });

  it("keeps what was typed in a dialog, and a list that cannot be read again", async () => {
    const { user } = await renderAs("editor", "/account");
    await user.click(await button("New token"));
    const form = within(await screen.findByRole("dialog"));
    await paste(user, form.getByLabelText("Name"), "kept");
    await paste(user, form.getByLabelText("Zone names"), "example.net");
    answer((_path, method) => method === "POST", make);
    await user.click(form.getByRole("button", { name: "Create token" }));
    await form.findByText(/the secret of the token is lost/);
    expect(form.queryByText("Could not create the token")).toBeNull();
    expect(form.getByLabelText<HTMLInputElement>("Name").value).toBe("kept");
    expect(form.getByLabelText<HTMLInputElement>("Zone names").value).toBe("example.net");
  });

  it("keeps the changes, and does not say that nothing was saved", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    await user.click(await button("Delete www AAAA"));
    answer((_path, method) => method === "POST", make);
    await user.click(await button("Save changes"));
    const review = within(await screen.findByRole("dialog", { name: "Review pending changes" }));
    expect(review.getByText("The changes may have been saved")).toBeDefined();
    expect(review.queryByText(/Nothing was saved/)).toBeNull();
    expect(review.getByText(unknown)).toBeDefined();
    expect(review.getByText("To be deleted")).toBeDefined();
  });

  it("keeps the user name of a sign-in and the fields of a new password", async () => {
    answer((path, method) => path === "/session" && method === "POST", make);
    const { user } = renderAt("/login");
    await paste(user, await screen.findByLabelText("User name"), "newcomer");
    await paste(user, screen.getByLabelText("Password"), simulatedPassword);
    await user.keyboard("{Enter}");
    await screen.findByText(unreadable);
    expect(screen.getByLabelText<HTMLInputElement>("User name").value).toBe("newcomer");
    vi.restoreAllMocks();
    await user.click(await button("Sign in"));
    await screen.findByRole("heading", { level: 1, name: "Change password" });
    for (const label of ["New password", "Repeat the new password"]) {
      await paste(user, screen.getByLabelText(label), "a long phrase of mine");
    }
    await paste(user, screen.getByLabelText("Current password"), simulatedPassword);
    answer((path, method) => path === "/me/password" && method === "PUT", make);
    await user.click(await button("Change password"));
    await screen.findByText(unknown);
    expect(screen.getByLabelText<HTMLInputElement>("New password").value).toBe(
      "a long phrase of mine",
    );
  });
});

describe("a page that cannot be drawn", () => {
  function quiet() {
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
  }

  it("says so inside the frame, and is drawn again when asked", async () => {
    quiet();
    const { user, router } = await renderAs("admin", "/no/such/page");
    const broken = vi.spyOn(Date.prototype, "toISOString").mockImplementation(() => {
      throw new Error("provoked by the test");
    });
    await user.click(screen.getByRole("link", { name: "Accounts" }));
    const heading = await screen.findByRole("heading", { level: 1, name: "Something went wrong" });
    expect((await screen.findByRole("alert")).textContent).toContain("could not be shown");
    expect(screen.getByRole("navigation", { name: "Main" })).toBeDefined();
    expect(screen.getByRole("main").contains(heading)).toBe(true);
    await waitFor(() => {
      expect(document.title).toBe("Something went wrong · udns-server");
    });
    broken.mockRestore();
    await user.click(screen.getByRole("link", { name: "Try again" }));
    await screen.findByRole("heading", { level: 1, name: "Accounts" });
    expect(router.state.location.pathname).toBe("/users");
    expect(router.state.historyAction).toBe("REPLACE");
    await screen.findByRole("link", { name: "editor" });
  });

  it("keeps the pending changes of a zone", async () => {
    quiet();
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    await user.click(await button("Delete www AAAA"));
    const { transport } = transportModule;
    const spy = vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      const response = await transport(path, init);
      if (!path.includes("/rrsets")) return response;
      // A type that this version of the interface has no form for.
      return new Response((await response.text()).replaceAll('"type":"A"', '"type":"LOC"'));
    });
    await user.clear(screen.getByLabelText("Name"));
    await user.click(await button("Edit www LOC"));
    expect((await screen.findByRole("alert")).textContent).toContain("could not be shown");
    expect(screen.getByRole("heading", { level: 1, name: "example.net Records" })).toBeDefined();
    expect(screen.getAllByRole("heading", { level: 1 })).toHaveLength(1);
    expect(screen.getByRole("link", { name: "Records (1 pending)" })).toBeDefined();
    spy.mockRestore();
    await user.click(screen.getByRole("link", { name: "Try again" }));
    await screen.findByText("1 pending change");
    expect(await button("Undo the change to www AAAA")).toBeDefined();
  });
});
