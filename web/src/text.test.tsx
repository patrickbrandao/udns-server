import { screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import * as transportModule from "./api/transport";
import { scenario } from "./mock/scenario";
import { renderAs } from "./test/render";

const markup = '<img data-hostile src="x" onerror="alert(1)">';

/** What the interface compares or parses, besides dates: everything else is text to show. */
const codes = new Set(
  "id version next_cursor role state dnssec type code algorithm origin use denial".split(" "),
);

function poison(value: unknown, key = ""): unknown {
  if (Array.isArray(value)) return value.map((item) => poison(item, key));
  if (typeof value === "object" && value !== null) {
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, poison(v, k)]));
  }
  if (typeof value !== "string" || codes.has(key) || /^\d{4}-\d\d-\d\dT/.test(value)) return value;
  return value + markup;
}

/** Adds markup to every text of every answer of the API. */
function poisonAnswers() {
  const { transport } = transportModule;
  vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
    // A name that came in an answer goes back in the next request.
    const response = await transport(path.replaceAll(encodeURIComponent(markup), ""), init);
    if (response.status === 204) return response;
    return new Response(JSON.stringify(poison(await response.json())), {
      status: response.status,
      headers: response.headers,
    });
  });
}

function expectText(minimum = 1) {
  expect(document.querySelector("[data-hostile]")).toBeNull();
  expect(document.body.textContent.split(markup).length - 1).toBeGreaterThanOrEqual(minimum);
}

describe("data is shown as text, never as HTML", () => {
  it.each([
    ["/zones", 100],
    ["/zones/example.net", 60],
    ["/zones/example.org/dnssec", 2],
    ["/zones/example.net/history", 20],
    ["/zones/example.net/tsig-keys", 4],
    ["/account", 2],
    ["/users", 8],
    ["/users/editor", 4],
    ["/servers", 8],
    ["/logs", 3],
    ["/logs/audit", 20],
    ["/logs/access", 200],
  ])("in %s", async (path, minimum) => {
    const account = path === "/account" ? "editor" : "admin";
    poisonAnswers();
    await renderAs(account, path);
    await waitFor(() => {
      expectText(minimum);
    });
  });

  it("in a TXT record, from the form to the list and the history", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=_dmarc");
    await user.click(await screen.findByRole("button", { name: "Edit _dmarc TXT" }));
    const form = within(await screen.findByRole("dialog"));
    await user.clear(form.getByLabelText("Text"));
    await user.type(form.getByLabelText("Text"), markup);
    await user.click(form.getByRole("button", { name: "Add to pending changes" }));
    const stored = `"${markup.replaceAll('"', '\\"')}"`;
    expect(await screen.findByText(stored)).toBeDefined();
    await user.click(screen.getByRole("button", { name: "Review" }));
    expect(within(await screen.findByRole("dialog")).getByText(stored)).toBeDefined();
    expect(document.querySelector("[data-hostile]")).toBeNull();
    scenario.set({ conflictNext: true });
    await user.click(screen.getByRole("button", { name: "Save 1 change" }));
    const mine = await screen.findByRole("region", { name: "Your value of _dmarc TXT" });
    expect(within(mine).getByText(stored)).toBeDefined();
    expect(document.querySelector("[data-hostile]")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Use your value of _dmarc TXT" }));
    await user.click(screen.getByRole("button", { name: "Save 1 change" }));
    await screen.findByText("1 change saved.");
    expect((await screen.findAllByText(stored)).length).toBeGreaterThan(0);
    await user.click(screen.getByRole("link", { name: "History" }));
    await user.click(
      (await screen.findAllByRole("button", { name: /^Show 1 change/ }))[0] as Element,
    );
    expect(screen.getByText(stored)).toBeDefined();
    expect(document.querySelector("[data-hostile]")).toBeNull();
  });

  it.each([
    [`/zones/${encodeURIComponent(markup)}`, "Zone not found"],
    [`/users/${encodeURIComponent(markup)}`, "Account not found"],
  ])("in the name that an address brings: %s", async (path, heading) => {
    await renderAs("admin", path);
    await screen.findByRole("heading", { level: 1, name: heading });
    expectText();
  });

  it("in an error message, of a list and of a form", async () => {
    poisonAnswers();
    const { user } = await renderAs("admin", "/zones/new");
    await user.type(await screen.findByLabelText("Zone name"), "example.net");
    await user.type(screen.getByLabelText("Name servers"), "ns1.example.net");
    await user.type(screen.getByLabelText("Contact"), "hostmaster@example.net");
    await user.click(screen.getByRole("button", { name: "Create zone" }));
    await screen.findByText(`The zone example.net already exists.${markup}`);
    expectText();
    await user.clear(screen.getByLabelText("Zone name"));
    await user.type(screen.getByLabelText("Zone name"), markup);
    await user.click(screen.getByRole("button", { name: "Create zone" }));
    await screen.findByText(/is not a valid name/);
    expectText();
    scenario.set({ responses: "failing" });
    await user.clear(screen.getByLabelText("Zone name"));
    await user.type(screen.getByLabelText("Zone name"), "new.example");
    await user.click(screen.getByRole("button", { name: "Create zone" }));
    await screen.findByText(`The server could not read its database.${markup}`);
    expectText();
  });
});
