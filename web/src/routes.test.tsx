import { render, screen, waitFor } from "@testing-library/react";
import { createMemoryRouter, RouterProvider, type RouteObject } from "react-router";
import { describe, expect, it, vi } from "vitest";
import { api } from "./api/client";
import * as transportModule from "./api/transport";
import { Layout } from "./layout/Layout";
import type { Access } from "./layout/access";
import { Root } from "./layout/Root";
import { simulatedPassword } from "./mock/state";
import { routes } from "./routes";
import { renderAs, renderAt } from "./test/render";

function pages(list: RouteObject[], parent = ""): { path: string; handle: unknown }[] {
  return list.flatMap((route) => {
    const path = `${parent}/${route.path ?? ""}`.replace(/\/+/g, "/");
    return route.children
      ? pages(route.children, path)
      : [{ path, handle: route.handle as unknown }];
  });
}

describe("who each page is for", () => {
  it("is declared by every page", () => {
    const found = pages(routes);
    expect(found.length).toBeGreaterThan(15);
    for (const { path, handle } of found) {
      expect(handle, path).toHaveProperty("access");
    }
  });

  it("shows to nobody a page that does not declare it", async () => {
    await api.login("admin", simulatedPassword);
    const forgotten: RouteObject = {
      element: <Root />,
      children: [
        { element: <Layout />, children: [{ path: "/forgotten", element: <h1>Forgotten</h1> }] },
      ],
    };
    render(
      <RouterProvider
        router={createMemoryRouter([forgotten], { initialEntries: ["/forgotten"] })}
      />,
    );
    await screen.findByRole("heading", { level: 1, name: "Page not found" });
    expect(screen.queryByText("Forgotten")).toBeNull();
  });

  it("shows to nobody such a page also when the frame is what refuses", async () => {
    await api.login("admin", simulatedPassword);
    const forgotten: RouteObject = {
      element: <Root />,
      children: [
        {
          element: <Layout />,
          handle: { guards: true },
          children: [{ path: "/forgotten", element: <h1>Forgotten</h1> }],
        },
      ],
    };
    render(
      <RouterProvider
        router={createMemoryRouter([forgotten], { initialEntries: ["/forgotten"] })}
      />,
    );
    await screen.findByRole("navigation", { name: "Main" });
    expect(screen.getByRole("heading", { level: 1 }).textContent).toBe("Page not found");
    expect(screen.queryByText("Forgotten")).toBeNull();
  });

  it("is asked for again with its whole address after the sign-in", async () => {
    const guarded: RouteObject = {
      element: <Root />,
      children: [
        { path: "/login", element: <h1>Sign in</h1>, handle: { access: "anyone", path: "login" } },
        { path: "/bare", element: <p>x</p>, handle: { access: "administrator", path: "bare" } },
      ],
    };
    const router = createMemoryRouter([guarded], { initialEntries: ["/bare?name=x"] });
    render(<RouterProvider router={router} />);
    await screen.findByRole("heading", { level: 1, name: "Sign in" });
    expect(router.state.location.state).toEqual({ from: "/bare?name=x" });
    expect(router.state.historyAction).toBe("REPLACE");
  });

  /** A page outside the frame, as `/login`, with whoever signed in. */
  async function openBare(access: Access | undefined, username?: string) {
    if (username !== undefined) await api.login(username, simulatedPassword);
    const bare: RouteObject = {
      element: <Root />,
      children: [
        { path: "/login", element: <h1>Sign in</h1>, handle: { access: "anyone", path: "login" } },
        {
          path: "/bare",
          element: <h1>Bare</h1>,
          ...(access === undefined ? {} : { handle: { access, path: "bare" } }),
        },
      ],
    };
    render(<RouterProvider router={createMemoryRouter([bare], { initialEntries: ["/bare"] })} />);
    return (await screen.findByRole("heading", { level: 1 })).textContent;
  }

  it.each([
    ["admin", undefined, "Page not found"],
    ["editor", "administrator", "Page not found"],
    ["admin", "administrator", "Bare"],
    [undefined, "administrator", "Sign in"],
    // The role in a zone is not known here.
    ["admin", "zone-viewer", "Page not found"],
    ["admin", "zone-administrator", "Page not found"],
    [undefined, "anyone", "Bare"],
  ] as const)("is also checked outside the frame: %s in one for %s", async (who, access, title) => {
    expect(await openBare(access, who)).toBe(title);
  });

  it("is known while the account is being read, and shows nothing of the page", async () => {
    vi.spyOn(transportModule, "transport").mockReturnValue(new Promise(() => undefined));
    void openBare("administrator");
    await screen.findByText("Loading your account…");
    expect(screen.queryByText("Bare")).toBeNull();
  });

  it("by role in a zone is only for pages of a zone", () => {
    for (const { path, handle } of pages(routes)) {
      const { access } = handle as { access: Access };
      if (access.startsWith("zone-")) expect(path).toMatch(/^\/zones\/:zone(\/|$)/);
    }
  });

  // The editor edits example.net and only reads example.org.
  it.each([
    ["editor", "/zones/example.net/settings"],
    ["editor", "/zones/example.org/settings"],
    ["editor", "/zones/example.org/tsig-keys"],
    ["viewer", "/zones/example.net/settings"],
    ["viewer", "/zones/example.net/tsig-keys"],
    ["editor", "/record-groups/std-site-01/settings"],
    ["viewer", "/record-groups/std-site-01/settings"],
    ["viewer", "/users/editor"],
    ["editor", "/zones/new"],
    ["editor", "/logs"],
    ["editor", "/logs/queries"],
    ["editor", "/logs/audit"],
    ["editor", "/logs/access"],
    ["viewer", "/logs"],
    ["viewer", "/logs/queries"],
    ["viewer", "/logs/audit"],
    ["viewer", "/logs/access"],
    ["editor", "/keys/tls"],
    ["editor", "/keys/system"],
    ["viewer", "/keys/tsig"],
    ["viewer", "/keys/tls"],
    ["viewer", "/keys/system"],
  ] as const)("hides what the API would refuse: %s in %s", async (username, path) => {
    const { container } = await renderAs(username, path);
    await screen.findByRole("heading", { level: 1, name: "Page not found" });
    await waitFor(() => {
      expect(container.querySelector(".loading")).toBeNull();
    });
    expect(container.querySelectorAll("main button, main input")).toHaveLength(0);
  });

  it.each([
    ["admin", "/zones/example.net/settings", "example.net Settings"],
    ["admin", "/zones/example.net/tsig-keys", "example.net TSIG keys"],
    ["editor", "/zones/example.net/tsig-keys", "example.net TSIG keys"],
    ["admin", "/zones/example.net/views", "example.net Views"],
    ["editor", "/zones/example.net/views", "example.net Views"],
    ["viewer", "/zones/example.net/views", "example.net Views"],
    ["admin", "/zones/example.net/generate", "example.net Generate ($GENERATE)"],
    ["editor", "/zones/example.net/generate", "example.net Generate ($GENERATE)"],
    ["viewer", "/zones/example.net/generate", "example.net Generate ($GENERATE)"],
    ["admin", "/record-groups", "Record groups"],
    ["editor", "/record-groups", "Record groups"],
    ["viewer", "/record-groups", "Record groups"],
    ["admin", "/record-groups/std-site-01", "std-site-01 Records"],
    ["editor", "/record-groups/std-site-01/zones", "std-site-01 Linked zones"],
    ["viewer", "/record-groups/std-site-01/history", "std-site-01 History"],
    ["admin", "/record-groups/std-site-01/settings", "std-site-01 Settings"],
    ["admin", "/keys", "DNSSEC Keys"],
    ["admin", "/keys/tsig", "TSIG Keys"],
    ["admin", "/keys/tls", "Server TLS & ACME"],
    ["admin", "/keys/system", "System Keys"],
    ["editor", "/keys", "DNSSEC Keys"],
    ["editor", "/keys/tsig", "TSIG Keys"],
    ["viewer", "/keys", "DNSSEC Keys"],
    ["admin", "/tree", "Domain tree"],
    ["editor", "/tree", "Domain tree"],
    ["viewer", "/tree", "Domain tree"],
    ["admin", "/search", "Search records"],
    ["editor", "/search", "Search records"],
    ["viewer", "/search", "Search records"],
  ] as const)("opens what the role allows: %s in %s", async (username, path, name) => {
    await renderAs(username, path);
    await screen.findByRole("heading", { level: 1, name });
  });
});

describe("the section of the page", () => {
  it.each([
    ["/zones/example.net/settings/", "example.net Settings", "Settings"],
    ["/Zones/example.net/Generate/", "example.net Generate ($GENERATE)", "Generate ($GENERATE)"],
    ["/Zones/example.net/Views/", "example.net Views", "Views"],
    ["/Zones/example.net/DNSSEC", "example.net DNSSEC", "DNSSEC"],
    ["/zones/example.net/TSIG-keys/", "example.net TSIG keys", "TSIG keys"],
    ["/zones/example.net/", "example.net Records", "Records"],
    ["/logs/Queries/", "Logged queries", "Logged queries"],
    ["/logs/Audit/", "Audit", "Audit"],
    ["/LOGS/", "Query logging and debug", "Query logging and debug"],
    ["/KEYS/", "DNSSEC Keys", "DNSSEC Keys"],
    ["/keys/TSIG/", "TSIG Keys", "TSIG Keys"],
    ["/keys/TLS/", "Server TLS & ACME", "Server TLS & ACME"],
    ["/keys/System/", "System Keys", "System Keys"],
  ])("is the one that the router opens: %s", async (path, name, tab) => {
    await renderAs("admin", path);
    await screen.findByRole("heading", { level: 1, name });
    await waitFor(() => {
      expect(document.title).toBe(`${name} · udns-server`);
    });
    expect((await screen.findByRole("link", { name: tab })).getAttribute("aria-current")).toBe(
      "page",
    );
  });

  it.each([
    ["/zones/example.net/settings", "example.net"],
    ["/zones/example.net/tsig-keys", "example.net"],
    ["/zones/example.net/history", "example.net History"],
  ])("is not announced before it is known who may open it: %s", async (path, name) => {
    await api.login("viewer", simulatedPassword);
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation((address, init) =>
      address === "/api/v1/zones/example.net"
        ? new Promise(() => undefined)
        : transport(address, init),
    );
    renderAt(path);
    await screen.findByText("Loading the zone…");
    expect(screen.getByRole("heading", { level: 1 }).textContent.trim()).toBe(name);
    expect(document.title).toBe(`${name} · udns-server`);
  });
});

describe("the link to the own account", () => {
  it("has a name in which nothing is hidden", async () => {
    const hidden = "ad\u200bmin";
    const encodedHidden = encodeURIComponent(hidden);
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      let nextInit = init;
      const headers = new Headers(init.headers);
      if (headers.get("X-UDNS-Account") === encodedHidden) {
        headers.set("X-UDNS-Account", "admin");
        nextInit = { ...init, headers };
      }
      const response = await transport(path, nextInit);
      if (path !== "/api/v1/me") return response;
      const me = (await response.json()) as object;
      return Response.json({ ...me, username: hidden });
    });
    await renderAs("admin", "/zones");
    await screen.findByText("example.net");
    const link = await screen.findByRole("link", { name: /^Your account, / });
    expect(link.getAttribute("aria-label")).toBe("Your account, ad[U+200B]min");
    expect(link.querySelector(".mark")?.getAttribute("data-mark")).toBe("U+200B");
    expect(screen.queryByRole("dialog")).toBeNull();
  });
});

describe("the notices at the top", () => {
  it("leave their height free above what receives the focus, while they are there", async () => {
    vi.spyOn(HTMLElement.prototype, "getBoundingClientRect").mockImplementation(function (
      this: HTMLElement,
    ) {
      const height = this.matches(".bars-limit") ? 340 : this.matches(".notices > *") ? 120 : 0;
      return { height } as DOMRect;
    });
    const { unmount } = await renderAs("admin", "/zones");
    const root = document.documentElement;
    expect(root.hasAttribute("data-fixed-bars")).toBe(true);
    expect(root.style.getPropertyValue("--notices-height")).toBe("120px");
    unmount();
    expect(root.hasAttribute("data-fixed-bars")).toBe(false);
    expect(root.style.getPropertyValue("--notices-height")).toBe("0px");
  });
});
