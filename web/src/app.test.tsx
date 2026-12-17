import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import { createMemoryRouter, RouterProvider } from "react-router";
import { describe, expect, it, vi } from "vitest";
import { api, setExpectedAccount } from "./api/client";
import { ExtrasContext } from "./layout/extras";
import { simulatedExtras } from "./mock/extras";
import { simulatedPassword } from "./mock/state";
import { ErrorPage } from "./pages/ErrorPage";
import { routes } from "./routes";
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

  it("shows all administrator screens including Logs and zone query logging in the product build", async () => {
    await api.login("admin", simulatedPassword);
    const router = createMemoryRouter(routes, {
      initialEntries: ["/zones/shop.example.com/settings"],
    });
    const { unmount } = render(
      <ExtrasContext value={{}}>
        <RouterProvider router={router} />
      </ExtrasContext>,
    );
    await screen.findByRole("heading", { level: 1, name: "shop.example.com Settings" });
    const mainNav = screen.getByRole("navigation", { name: "Main" });
    expect(mainNav.textContent).toContain("Zones");
    expect(mainNav.textContent).toContain("Accounts");
    expect(screen.getByRole("link", { name: "Servers" }).getAttribute("href")).toBe("/servers");
    expect(screen.getByRole("link", { name: "Logs" }).getAttribute("href")).toBe("/logs");
    const zoneNav = screen.getByRole("navigation", { name: "Zone sections" });
    expect(zoneNav.textContent).toContain("Records");
    expect(zoneNav.textContent).toContain("DNSSEC");
    expect(zoneNav.textContent).toContain("History");
    expect(screen.getByRole("link", { name: "TSIG keys" }).getAttribute("href")).toBe(
      "/zones/shop.example.com/tsig-keys",
    );
    expect(zoneNav.textContent).toContain("Settings");
    expect(screen.getByRole("link", { name: "Change it" }).getAttribute("href")).toBe(
      "/zones/shop.example.com/settings",
    );
    expect(screen.getByRole("button", { name: "Delete zone…" })).toBeDefined();
    expect(screen.getByRole("button", { name: "Turn query logging off" })).toBeDefined();
    unmount();

    // Editor sees TSIG keys in an editable zone, never Servers, Logs or Settings.
    setExpectedAccount(undefined);
    await api.login("editor", simulatedPassword);
    const editorRouter = createMemoryRouter(routes, { initialEntries: ["/zones/example.net"] });
    const editorView = render(
      <ExtrasContext value={{}}>
        <RouterProvider router={editorRouter} />
      </ExtrasContext>,
    );
    expect((await screen.findByRole("link", { name: "TSIG keys" })).getAttribute("href")).toBe(
      "/zones/example.net/tsig-keys",
    );
    expect(screen.queryByRole("link", { name: "Servers" })).toBeNull();
    expect(screen.queryByRole("link", { name: "Logs" })).toBeNull();
    expect(screen.queryByRole("link", { name: "Settings" })).toBeNull();
    editorView.unmount();

    // Viewer never sees TSIG keys, Servers, Logs or Settings.
    setExpectedAccount(undefined);
    await api.login("viewer", simulatedPassword);
    const viewerRouter = createMemoryRouter(routes, { initialEntries: ["/zones/example.net"] });
    render(
      <ExtrasContext value={{}}>
        <RouterProvider router={viewerRouter} />
      </ExtrasContext>,
    );
    await screen.findByText("viewer");
    expect(screen.queryByRole("link", { name: "TSIG keys" })).toBeNull();
    expect(screen.queryByRole("link", { name: "Servers" })).toBeNull();
    expect(screen.queryByRole("link", { name: "Logs" })).toBeNull();
    expect(screen.queryByRole("link", { name: "Settings" })).toBeNull();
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
