import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { createMemoryRouter, RouterProvider } from "react-router";
import { describe, expect, it, vi } from "vitest";
import * as transportModule from "../api/transport";
import { ExtrasContext } from "../layout/extras";
import { scenario } from "../mock/scenario";
import { api } from "../api/client";
import { simulatedPassword } from "../mock/state";
import { routes } from "../routes";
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
    const { signal } = new AbortController();
    const change = { enabled: true, hours: 4 };
    for (const name of what) {
      const path = name === "debug" ? "debug" : "query-log";
      await api.setServerSwitch(path, await api.serverSwitch(path, signal), change);
    }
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
    ["isolated", ["query log", "debug"], "Query logging is on. Debug mode is on."],
    ["synchronized", ["query log", "debug"], "Query logging is on. Debug mode is on."],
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

  it("tells an administrator, and nobody else, what the server warns of", async () => {
    scenario.set({ warning: true });
    const { unmount } = await renderAs("viewer", "/zones");
    await screen.findByRole("status", { name: "Server state" });
    await screen.findByRole("heading", { level: 1, name: "Zones" });
    expect(screen.queryByText("No copy of the data is being made.")).toBeNull();
    unmount();
    await renderAs("admin", "/zones");
    const warning = await screen.findByText("No copy of the data is being made.");
    expect(warning.closest("details")).toBeNull();
  });

  it("counts what it has no short text for, and folds it with the rest", async () => {
    const { transport } = transportModule;
    const response = async (): Promise<Response> => {
      const answer = await transport("/api/v1/status", { method: "GET" });
      const warnings = [{ code: "backup_failed", detail: "The last copy failed." }];
      return Response.json({ ...((await answer.json()) as object), missing_secrets: 2, warnings });
    };
    await api.login("admin", simulatedPassword);
    const answer = await response();
    answerStatus(() => answer.clone());
    const { user } = await renderAs("admin", "/zones");
    await user.click(await screen.findByText("2 warnings for administrators."));
    expect(screen.getByText(/^The secret part of 2 items have not arrived/)).toBeDefined();
    expect(screen.getByText("The last copy failed.").closest("details")?.open).toBe(true);
  });

  const tones = { danger: "status-danger", warning: "status-warning" };

  it.each([
    ["isolated", "ns1 is isolated.", "danger"],
    ["delayed", "ns1 is delayed.", "warning"],
    ["partial", "ns1 reaches 2 of 3 servers.", "warning"],
    ["waiting", "ns1 is making its first copy.", "warning"],
    ["synchronized", undefined, "warning"],
  ] as const)("is beside the changes before they are saved: %s", async (server, text, tone) => {
    scenario.set({ server });
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    await user.click(await screen.findByRole("button", { name: "Delete www AAAA" }));
    const bar = await screen.findByRole("region", { name: "Pending changes" });
    await user.click(within(bar).getByRole("button", { name: "Review" }));
    const review = await screen.findByRole("dialog", { name: "Review pending changes" });
    for (const place of [bar, review]) {
      // The style sheet hides it where the notices stay on the screen: see the browser test.
      const line = place.querySelector(".server-state");
      expect(line?.textContent).toBe(text);
      if (line === null) continue;
      for (const [name, style] of Object.entries(tones)) {
        expect(line.classList.contains(style)).toBe(name === tone);
      }
      // It depends on the height that is measured: inside of it, the two would chase each other.
      expect(line.closest(".pending-bar")).toBeNull();
    }
    expect(bar.querySelector(".pending-bar")).not.toBeNull();
    expect(within(review).getByText("Simulated data: no server is changed.")).toBeDefined();
  });

  it.each([
    [502, "The server is not answering."],
    [500, "The server could not tell its state."],
  ])("is beside the changes also when nobody knows it: %s", async (status, text) => {
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    await user.click(await screen.findByRole("button", { name: "Delete www AAAA" }));
    answerStatus(() => new Response("", { status }));
    await user.click(screen.getByRole("button", { name: "Prototype controls" }));
    await user.selectOptions(screen.getByLabelText("State of this server"), "isolated");
    const bar = await screen.findByRole("region", { name: "Pending changes" });
    const line = (await within(bar).findByText(text)).closest(".server-state");
    expect(line?.classList.contains(tones.danger)).toBe(true);
    expect(line?.classList.contains(tones.warning)).toBe(false);
  });

  it("is read aloud when it changes while somebody reviews the changes", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    await user.click(await screen.findByRole("button", { name: "Delete www AAAA" }));
    await user.click(screen.getByRole("button", { name: "Review" }));
    const review = within(await screen.findByRole("dialog", { name: "Review pending changes" }));
    // A screen reader reads what comes into a region that was already there. The one at the top of
    // the page is not for who is in the dialog.
    const region = review.getByRole("status");
    expect(region.textContent).toBe("");
    const states = {
      isolated: "ns1 is isolated.",
      delayed: "ns1 is delayed.",
      synchronized: "ns1 is synchronized.",
      partial: "ns1 reaches 2 of 3 servers.",
    } as const;
    for (const [server, text] of Object.entries(states)) {
      fireEvent.change(screen.getByLabelText("State of this server"), {
        target: { value: server },
      });
      await waitFor(() => {
        expect(region.textContent).toBe(text);
      });
      expect(review.getByRole("status")).toBe(region);
      expect(region.querySelectorAll(".status-ok")).toHaveLength(server === "synchronized" ? 1 : 0);
    }
  });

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

  it("links administrators to Servers and Logs in the product build", async () => {
    scenario.set({ server: "isolated" });
    await turnOn("query log", "debug");
    const router = createMemoryRouter(routes, { initialEntries: ["/zones"] });
    render(
      <ExtrasContext value={{}}>
        <RouterProvider router={router} />
      </ExtrasContext>,
    );
    const region = within(await screen.findByRole("status", { name: "Server state" }));
    await region.findByText(/ns1 is isolated/);
    const serversLink = region.getByRole("link", { name: "See the servers", hidden: true });
    expect(serversLink.getAttribute("href")).toBe("/servers");
    expect(
      region.getByRole("link", { name: "Change query logging", hidden: true }).getAttribute("href"),
    ).toBe("/logs");
    expect(
      region.getByRole("link", { name: "Change debug mode", hidden: true }).getAttribute("href"),
    ).toBe("/logs");
    expect(region.getByText(/with the address of who asks/)).toBeDefined();
    expect(region.getByText(/recording DNS and API requests with IP addresses/)).toBeDefined();
  });

  it("shows operational warnings for backup_disabled, backup_failed and certificate_not_renewed only to administrators", async () => {
    const { transport } = transportModule;
    await api.login("admin", simulatedPassword);
    const base = (await (await transport("/api/v1/status", { method: "GET" })).json()) as Record<
      string,
      unknown
    >;
    const answer = Response.json({
      ...base,
      warnings: [
        { code: "backup_disabled", detail: "" },
        { code: "backup_failed", detail: "The last automatic backup failed. disk full" },
        {
          code: "certificate_not_renewed",
          detail: "The HTTPS certificate could not be renewed. ACME timeout",
        },
      ],
    });
    answerStatus(() => answer.clone());
    const { user, unmount } = await renderAs("admin", "/zones");
    const region = within(await screen.findByRole("status", { name: "Server state" }));
    await user.click(await region.findByText("3 warnings for administrators."));
    expect(region.getByText("Automatic backups are not enabled.")).toBeDefined();
    expect(region.getByText("The last automatic backup failed. disk full")).toBeDefined();
    expect(
      region.getByText("The HTTPS certificate could not be renewed. ACME timeout"),
    ).toBeDefined();
    unmount();

    await renderAs("editor", "/zones");
    await screen.findByRole("heading", { level: 1, name: "Zones" });
    expect(screen.queryByText(/Automatic backups/)).toBeNull();
    expect(screen.queryByText(/certificate could not be renewed/)).toBeNull();
  });

  it.each([
    [0, "ns1 is isolated: it does not reach any other server."],
    [1, "ns1 is isolated: it does not reach the other server."],
    [2, "ns1 is isolated: it reaches none of the other 2 servers."],
  ] as const)(
    "uses accurate isolated phrasing for %d peers and singular phrasing for one missing secret",
    async (peersTotal, expectedProblem) => {
      const { transport } = transportModule;
      await api.login("admin", simulatedPassword);
      const base = (await (await transport("/api/v1/status", { method: "GET" })).json()) as Record<
        string,
        unknown
      >;
      const answer = Response.json({
        ...base,
        state: "isolated",
        peers_total: peersTotal,
        peers_connected: 0,
        missing_secrets: 1,
        warnings: [],
      });
      answerStatus(() => answer.clone());
      const { user } = await renderAs("admin", "/zones");
      const region = within(await screen.findByRole("status", { name: "Server state" }));
      expect(await region.findByText(expectedProblem)).toBeDefined();
      expect(region.queryByText(/0 servers/)).toBeNull();
      await user.click(await region.findByText("1 warning for administrators."));
      expect(
        region.getByText(/^The secret part of 1 item has not arrived from the other servers yet\./),
      ).toBeDefined();
    },
  );

  it("shows geoip_unavailable warning only to administrators, with fallback text when detail is empty", async () => {
    const { transport } = transportModule;
    await api.login("admin", simulatedPassword);
    const base = (await (await transport("/api/v1/status", { method: "GET" })).json()) as Record<
      string,
      unknown
    >;

    const withDetail = Response.json({
      ...base,
      warnings: [
        {
          code: "geoip_unavailable",
          detail:
            "Country views are configured, but no GeoIP database is loaded. Country conditions will not match.",
        },
      ],
    });
    let current = withDetail;
    answerStatus(() => current.clone());
    const first = await renderAs("admin", "/zones");
    const region = within(await screen.findByRole("status", { name: "Server state" }));
    expect(
      await region.findByText(
        "Country views are configured, but no GeoIP database is loaded. Country conditions will not match.",
      ),
    ).toBeDefined();
    first.unmount();

    current = Response.json({
      ...base,
      warnings: [{ code: "geoip_unavailable", detail: "" }],
    });
    const second = await renderAs("admin", "/zones");
    const secondRegion = within(await screen.findByRole("status", { name: "Server state" }));
    expect(
      await secondRegion.findByText(
        "The GeoIP database is unavailable; country view conditions will not match.",
      ),
    ).toBeDefined();
    second.unmount();

    await renderAs("viewer", "/zones");
    await screen.findByRole("heading", { level: 1, name: "Zones" });
    expect(screen.queryByText(/GeoIP database/i)).toBeNull();
  });

  it("prevents overlapping status polls and times out a hung poll after 10 seconds", async () => {
    await api.login("admin", simulatedPassword);
    const { transport } = transportModule;
    let statusCalls = 0;
    let resolveFirstStarted!: () => void;
    const firstStarted = new Promise<void>((resolve) => {
      resolveFirstStarted = resolve;
    });
    vi.spyOn(transportModule, "transport").mockImplementation((path, init) => {
      if (path === "/api/v1/status") {
        statusCalls += 1;
        if (statusCalls === 1) resolveFirstStarted();
        return new Promise<Response>((_resolve, reject) => {
          init.signal?.addEventListener("abort", () => {
            reject(new DOMException("Aborted", "AbortError"));
          });
        });
      }
      return transport(path, init);
    });

    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "setInterval", "clearInterval"] });
    try {
      const router = createMemoryRouter(routes, { initialEntries: ["/zones"] });
      render(
        <ExtrasContext value={{}}>
          <RouterProvider router={router} />
        </ExtrasContext>,
      );
      await firstStarted;
      expect(statusCalls).toBe(1);
      // Advance 9s: still waiting on the first poll, no second overlapping request started.
      await act(async () => {
        await vi.advanceTimersByTimeAsync(9_000);
      });
      expect(statusCalls).toBe(1);
      // Advance 1.5s past the 10s poll timeout -> first poll times out cleanly, shows no_answer.
      await act(async () => {
        await vi.advanceTimersByTimeAsync(1_500);
      });
      expect(statusCalls).toBe(1);
      expect(screen.getByText(/The server is not answering/)).toBeDefined();
      // Next poll fires only after the 15s interval elapses following settlement.
      await act(async () => {
        await vi.advanceTimersByTimeAsync(15_000);
      });
      expect(statusCalls).toBe(2);
    } finally {
      vi.useRealTimers();
    }
  });
});
