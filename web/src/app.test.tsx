import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { createMemoryRouter, RouterProvider } from "react-router";
import { describe, expect, it, vi } from "vitest";
import { ErrorPage } from "./pages/ErrorPage";
import { seriousViolations } from "./test/axe";
import { renderAt } from "./test/render";

describe("layout", () => {
  it("shows the overview with the main navigation", async () => {
    renderAt("/");

    expect(screen.getByRole("heading", { level: 1, name: "Overview" })).toBeDefined();
    const nav = screen.getByRole("navigation", { name: "Main" });
    const current = nav.querySelector('[aria-current="page"]');
    expect(current?.textContent).toBe("Overview");
    expect(screen.getByRole("main").id).toBe("main");
    await waitFor(() => {
      expect(document.title).toBe("Overview · udns-server");
    });
  });

  it("offers a skip link to the main region as the first focusable element", async () => {
    const user = userEvent.setup();
    renderAt("/");

    await user.tab();
    const skip = screen.getByRole("link", { name: "Skip to content" });
    expect(document.activeElement).toBe(skip);
    expect(skip.getAttribute("href")).toBe("#main");
  });

  it("does not move focus on the first render", () => {
    renderAt("/");
    expect(document.activeElement).toBe(document.body);
  });

  it("has no serious accessibility violations", async () => {
    const { container } = renderAt("/");
    expect(await seriousViolations(container)).toEqual([]);
  });
});

describe("not found page", () => {
  it("shows the unknown address", async () => {
    renderAt("/no/such/page");

    expect(screen.getByRole("heading", { level: 1, name: "Page not found" })).toBeDefined();
    expect(screen.getByText("/no/such/page")).toBeDefined();
    await waitFor(() => {
      expect(document.title).toBe("Page not found · udns-server");
    });
  });

  it("returns to the overview with the keyboard and focuses its heading", async () => {
    const user = userEvent.setup();
    const { router } = renderAt("/no/such/page");

    const link = screen.getByRole("link", { name: "Go to the overview" });
    link.focus();
    await user.keyboard("{Enter}");

    await waitFor(() => {
      expect(router.state.location.pathname).toBe("/");
    });
    const heading = screen.getByRole("heading", { level: 1, name: "Overview" });
    await waitFor(() => {
      expect(document.activeElement).toBe(heading);
    });
  });

  it("has no serious accessibility violations", async () => {
    const { container } = renderAt("/missing");
    expect(await seriousViolations(container)).toEqual([]);
  });
});

describe("navigation", () => {
  it("focuses the heading of the new page after a navigation from the menu", async () => {
    const user = userEvent.setup();
    renderAt("/elsewhere");

    await user.click(screen.getByRole("link", { name: "Overview" }));

    const heading = await screen.findByRole("heading", { level: 1, name: "Overview" });
    await waitFor(() => {
      expect(document.activeElement).toBe(heading);
    });
  });
});

describe("error page", () => {
  function renderFailing(loader: () => never) {
    const router = createMemoryRouter([
      { path: "/", loader, element: <p>unreachable</p>, errorElement: <ErrorPage /> },
    ]);
    return render(<RouterProvider router={router} />);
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
