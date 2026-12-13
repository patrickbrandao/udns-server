import { act, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import * as transportModule from "../api/transport";
import { scenario } from "../mock/scenario";
import { api } from "../api/client";
import { simulatedPassword } from "../mock/state";
import { renderAs } from "../test/render";

/** Makes only the route of the server state answer this. */
function answerStatus(answer: () => Response) {
  const { transport } = transportModule;
  vi.spyOn(transportModule, "transport").mockImplementation((path, init) =>
    path === "/api/v1/status"
      ? new Promise((resolve) => {
          resolve(answer());
        })
      : transport(path, init),
  );
}

const unanswered = /The server is not answering/;
const unknown = /The server could not tell its state/;

describe("state of the server", () => {
  it.each([
    [
      "nothing answers",
      () => {
        throw new TypeError("offline");
      },
      unanswered,
    ],
    ["only a proxy answers", () => new Response("", { status: 502 }), unanswered],
    ["the server answers with an error", () => new Response("", { status: 500 }), unknown],
  ])("says what is wrong when %s", async (_, answer, text) => {
    answerStatus(answer);
    await renderAs("admin", "/zones");
    expect(await screen.findByText(text)).toBeDefined();
  });

  it("does not take the end of the session for a server that does not answer", async () => {
    const { user } = await renderAs("admin", "/account");
    await screen.findByText("You have no API tokens.");
    const spy = vi.spyOn(transportModule, "transport");
    await user.click(screen.getByRole("button", { name: "Prototype controls" }));
    await user.click(screen.getByRole("button", { name: "End my session" }));
    await screen.findByRole("dialog", { name: "Your session has ended" });
    const asked = spy.mock.calls.findIndex(([path]) => path === "/api/v1/status");
    expect(((await spy.mock.results[asked]?.value) as Response).status).toBe(401);
    await act(() => Promise.resolve());
    expect(screen.queryByText(unanswered)).toBeNull();
    expect(screen.queryByText(unknown)).toBeNull();
  });

  /** Turns on what administrators can turn on, before the page opens. */
  async function turnOn(...what: ("query log" | "debug")[]) {
    await api.login("admin", simulatedPassword);
    if (what.includes("query log")) await api.setServerQueryLog(24);
    if (what.includes("debug")) await api.setDebug(4);
  }
  const logging = /Every query to this server is being logged/;
  const debugging = /Debug mode is on until/;

  it.each([
    ["query log", logging],
    ["debug", debugging],
  ] as const)("says it all at once when there is only one thing on: %s", async (what, text) => {
    await turnOn(what);
    await renderAs("admin", "/zones");
    expect((await screen.findByText(text)).closest("details")).toBeNull();
  });

  it.each([
    ["isolated", ["query log", "debug"], "Query logging and debug mode are on."],
    ["synchronized", ["query log", "debug"], "Query logging and debug mode are on."],
    ["delayed", ["query log"], "Query logging is on."],
    ["partial", ["debug"], "Debug mode is on."],
  ] as const)(
    "keeps every notice, and folds what was turned on: %s, %j",
    async (server, what, summary) => {
      scenario.set({ server });
      await turnOn(...what);
      const { user } = await renderAs("admin", "/zones");
      const region = within(await screen.findByRole("status", { name: "Server state" }));
      const folded = await region.findByText(summary);
      const details = folded.closest("details");
      // A `summary` opens with the keyboard, and screen readers announce it as what opens.
      expect(folded.closest("summary")).not.toBeNull();
      expect(details?.open).toBe(false);
      expect(region.queryByText(logging) !== null).toBe(what.some((w) => w === "query log"));
      expect(region.queryByText(debugging) !== null).toBe(what.some((w) => w === "debug"));
      await user.click(folded);
      expect(details?.open).toBe(true);
      expect(details?.querySelectorAll('a[href="/logs"]')).toHaveLength(what.length);
      const state = region.queryByText(/ns1 (is|reaches)/);
      expect(state === null).toBe(server === "synchronized");
      expect(state === null || !details?.contains(state)).toBe(true);
    },
  );

  it.each(["editor", "viewer"] as const)(
    "does not tell what was turned on to who cannot change it: %s",
    async (username) => {
      scenario.set({ server: "isolated" });
      await turnOn("query log", "debug");
      await renderAs(username, "/zones");
      const region = within(await screen.findByRole("status", { name: "Server state" }));
      await region.findByText(/ns1 is isolated/);
      for (const text of [logging, debugging, /[Qq]uery logging/, /[Dd]ebug mode/]) {
        expect(region.queryByText(text)).toBeNull();
      }
      expect(region.queryByRole("link")).toBeNull();
    },
  );

  it("keeps the notice of the server above the header, with what it means folded", async () => {
    scenario.set({ server: "isolated" });
    const { container, user } = await renderAs("viewer", "/zones");
    const notice = await screen.findByText(/ns1 is isolated/);
    expect(container.querySelector(".notices")?.contains(notice)).toBe(true);
    const details = notice.closest("details");
    expect(details?.open).toBe(false);
    await user.click(notice);
    expect(details?.open).toBe(true);
    expect(details?.textContent).toContain("It still answers queries");
  });
});
