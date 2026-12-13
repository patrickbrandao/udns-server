import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import { createMemoryRouter, RouterProvider } from "react-router";
import { describe, expect, it, vi } from "vitest";
import { ExtrasContext } from "./layout/extras";
import { simulatedExtras } from "./mock/extras";
import { ErrorPage } from "./pages/ErrorPage";
import { renderAs, renderAt } from "./test/render";

describe("layout", () => {
  it("warns on every page that the data is simulated", async () => {
    renderAt("/login");
    expect(await screen.findByText("Prototype with simulated data.")).toBeDefined();
    cleanup();
    await renderAs("admin", "/zones");
    expect(screen.getByText("Prototype with simulated data.")).toBeDefined();
  });

  it("opens the zones first, with the main navigation", async () => {
    const { router } = await renderAs("admin", "/");

    await screen.findByRole("heading", { level: 1, name: "Zones" });
    expect(router.state.location.pathname).toBe("/zones");
    const nav = screen.getByRole("navigation", { name: "Main" });
    expect(nav.querySelector('[aria-current="page"]')?.textContent).toBe("Zones");
    expect(screen.getByRole("main").id).toBe("main");
    await waitFor(() => {
      expect(document.title).toBe("Zones · udns-server");
    });
  });

  it("offers a skip link to the main region as the first focusable element", async () => {
    const { user } = await renderAs("admin", "/zones");
    act(() => {
      (document.activeElement as HTMLElement).blur();
    });
    await user.tab();
    const skip = screen.getByRole("link", { name: "Skip to content" });
    expect(document.activeElement).toBe(skip);
    expect(skip.getAttribute("href")).toBe("#main");
  });

  it("does not move focus on the first render", async () => {
    await renderAs("admin", "/zones");
    expect(document.activeElement).toBe(document.body);
  });

  it("focuses the heading of the new page after a navigation from the menu", async () => {
    const { user } = await renderAs("admin", "/zones");
    await user.click(screen.getByRole("link", { name: "Servers" }));
    const heading = await screen.findByRole("heading", { level: 1, name: "Servers" });
    await waitFor(() => {
      expect(document.activeElement).toBe(heading);
    });
  });

  it("hides from other accounts the pages of administrators", async () => {
    await renderAs("editor", "/servers");
    expect(screen.getByRole("heading", { level: 1, name: "Page not found" })).toBeDefined();
    for (const name of ["Accounts", "Servers", "Logs"]) {
      expect(screen.queryByRole("link", { name })).toBeNull();
    }
  });
});

describe("not found page", () => {
  it("shows the unknown address and returns to the zones", async () => {
    const { user, router } = await renderAs("admin", "/no/such/page");
    expect(screen.getByRole("heading", { level: 1, name: "Page not found" })).toBeDefined();
    expect(screen.getByText("/no/such/page")).toBeDefined();
    await user.click(screen.getByRole("link", { name: "Go to the zones" }));
    await waitFor(() => {
      expect(router.state.location.pathname).toBe("/zones");
    });
  });
});

describe("error page", () => {
  function renderFailing(loader: () => never) {
    const router = createMemoryRouter([
      { path: "/", loader, element: <p>unreachable</p>, errorElement: <ErrorPage /> },
    ]);
    return render(
      <ExtrasContext value={simulatedExtras}>
        <RouterProvider router={router} />
      </ExtrasContext>,
    );
  }

  it("explains an unexpected error", async () => {
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    renderFailing(() => {
      throw new Error("boom");
    });

    expect(
      await screen.findByRole("heading", { level: 1, name: "Something went wrong" }),
    ).toBeDefined();
    expect(screen.getByText("An unexpected error stopped this page.")).toBeDefined();
    expect(screen.getByText("Prototype with simulated data.")).toBeDefined();
    expect(screen.getByRole("link", { name: "Reload the interface" }).getAttribute("href")).toBe(
      "/",
    );
  });

  it("shows the status of an error response", async () => {
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    vi.spyOn(console, "warn").mockImplementation(() => undefined);
    renderFailing(() => {
      // eslint-disable-next-line @typescript-eslint/only-throw-error -- routers expect thrown responses
      throw new Response("gone", { status: 410, statusText: "Gone" });
    });

    expect(await screen.findByText("410 Gone")).toBeDefined();
  });
});
