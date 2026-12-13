import { render, screen, waitFor } from "@testing-library/react";
import { createMemoryRouter, RouterProvider, type RouteObject } from "react-router";
import { describe, expect, it } from "vitest";
import { api } from "./api/client";
import { Layout } from "./layout/Layout";
import { Root } from "./layout/Root";
import { simulatedPassword } from "./mock/state";
import { routes } from "./routes";
import { renderAs } from "./test/render";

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

  // The editor edits example.net and only reads example.org.
  it.each([
    ["editor", "/zones/example.net/settings"],
    ["editor", "/zones/example.org/settings"],
    ["editor", "/zones/example.org/tsig-keys"],
    ["viewer", "/zones/example.net/settings"],
    ["viewer", "/zones/example.net/tsig-keys"],
    ["viewer", "/users/editor"],
    ["editor", "/zones/new"],
    ["editor", "/logs/audit"],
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
  ] as const)("opens what the role allows: %s in %s", async (username, path, name) => {
    await renderAs(username, path);
    await screen.findByRole("heading", { level: 1, name });
  });
});
