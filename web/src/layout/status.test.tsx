import { act, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import * as transportModule from "../api/transport";
import { scenario } from "../mock/scenario";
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
