import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import * as transportModule from "../api/transport";
import { simulation } from "../mock/server";
import { seriousViolations } from "../test/axe";
import { paste, renderAs } from "../test/render";

describe("F22 pagination and All-mode virtualization", () => {
  it("paginates Zones with URL sync, localStorage persistence, and safe storage fallback", async () => {
    const { user, router, unmount } = await renderAs("admin", "/zones");
    await screen.findByText(/Showing 1–100 of \d+ zones\./);

    // Switch to 25 per page -> persists to localStorage and syncs URL.
    await user.selectOptions(await screen.findByLabelText("Items per page"), "25");
    await screen.findByText(/Showing 1–25 of \d+ zones\./);
    expect(router.state.location.search).toContain("per_page=25");
    expect(localStorage.getItem("udns.perPage.zones")).toBe("25");

    // Navigate to Page 2 -> updates ?page=2 while preserving ?per_page=25.
    await user.click(await screen.findByRole("button", { name: "Next page" }));
    await screen.findByText(/Showing 26–50 of \d+ zones\./);
    expect(router.state.location.search).toContain("page=2");
    expect(router.state.location.search).toContain("per_page=25");

    // Jump to Last and back to First.
    await user.click(await screen.findByRole("button", { name: "Last page" }));
    await waitFor(() => {
      expect(screen.getByRole<HTMLButtonElement>("button", { name: "Next page" }).disabled).toBe(
        true,
      );
    });
    await user.click(await screen.findByRole("button", { name: "First page" }));
    await screen.findByText(/Showing 1–25 of \d+ zones\./);

    // Reload without URL query -> remembers 25 from localStorage.
    unmount();
    const second = await renderAs("admin", "/zones");
    await screen.findByText(/Showing 1–25 of \d+ zones\./);
    expect((await screen.findByLabelText<HTMLSelectElement>("Items per page")).value).toBe("25");

    // Safe fallback when localStorage throws SecurityError.
    const spy = vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new Error("QuotaExceededError");
    });
    await second.user.selectOptions(await screen.findByLabelText("Items per page"), "50");
    await screen.findByText(/Showing 1–50 of \d+ zones\./);
    spy.mockRestore();
  });

  it("virtualizes 500+ zones in All mode and shifts rows on scroll with zero axe violations", async () => {
    simulation.seedBulkZones(500);
    const { user, container } = await renderAs("admin", "/zones");
    await screen.findByText(/Showing 1–100 of \d+ zones\./);

    await user.selectOptions(await screen.findByLabelText("Items per page"), "all");
    await screen.findByText(/Showing all \d+ zones\./);

    // VirtualRows keeps the DOM row count bounded far below the 600+ total zones.
    const initialRows = container.querySelectorAll("tbody tr[role='row']");
    expect(initialRows.length).toBeGreaterThan(10);
    expect(initialRows.length).toBeLessThan(100);
    expect(await screen.findByRole("link", { name: "bulk-0001.example.net" })).toBeDefined();

    // Simulate scrolling down ~250 rows -> window shifts cleanly to later zones.
    Object.defineProperty(window, "scrollY", { value: 250 * 44, configurable: true });
    act(() => {
      window.dispatchEvent(new Event("scroll"));
    });
    expect(await screen.findByRole("link", { name: "bulk-0250.example.net" })).toBeDefined();
    Object.defineProperty(window, "scrollY", { value: 0, configurable: true });

    expect(await seriousViolations(container)).toEqual([]);
  });

  it("initializes VirtualRows accurately when mounted with window.scrollY > 0", async () => {
    simulation.seedBulkZones(500);
    Object.defineProperty(window, "scrollY", { value: 220 * 44, configurable: true });
    try {
      await renderAs("admin", "/zones?per_page=all");
      await screen.findByText(/Showing all \d+ zones\./);
      expect(await screen.findByRole("link", { name: "bulk-0220.example.net" })).toBeDefined();
    } finally {
      Object.defineProperty(window, "scrollY", { value: 0, configurable: true });
    }
  });

  it("displays a clear truncation notice when list-all is capped and switches back to paginated view", async () => {
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      const res = await transport(path, init);
      if (path.startsWith("/api/v1/zones") && path.includes("per_page=all") && res.ok) {
        const body = (await res.json()) as Record<string, unknown>;
        return Response.json({ ...body, total_count: 15000, truncated: true });
      }
      return res;
    });

    const { user } = await renderAs("admin", "/zones?per_page=all");
    await screen.findByText("Result limit reached");
    await screen.findByText(/Showing first \d+ of 15,000 zones \(limit reached\)\./);
    await user.click(await screen.findByRole("button", { name: "Switch to paginated view" }));
    await screen.findByText(/Showing 1–100 of \d+ zones\./);
  });

  it("remembers List | Tree view switcher preference on ZonesPage and TreePage", async () => {
    const { user, unmount } = await renderAs("admin", "/zones");
    await screen.findByRole("heading", { level: 1, name: "Zones" });
    await user.click(await screen.findByRole("button", { name: "Tree" }));
    await screen.findByRole("heading", { level: 1, name: "Domain tree" });
    expect(localStorage.getItem("udns.zonesView")).toBe("tree");

    // Reopening /zones without query params redirects to /tree per remembered preference.
    unmount();
    const again = await renderAs("admin", "/zones");
    await screen.findByRole("heading", { level: 1, name: "Domain tree" });

    // Switching back to List persists "list" and returns to /zones.
    await again.user.click(await screen.findByRole("button", { name: "List" }));
    await screen.findByRole("heading", { level: 1, name: "Zones" });
    expect(localStorage.getItem("udns.zonesView")).toBe("list");
  });

  it("paginates RecordsPage and RecordGroupsPage and supports All mode", async () => {
    const { user, unmount } = await renderAs("admin", "/zones/big.example.net");
    await screen.findByText(/Showing 1–100 of 262 record sets\./);
    await user.selectOptions(await screen.findByLabelText("Items per page"), "25");
    await screen.findByText(/Showing 1–25 of 262 record sets\./);
    await user.click(await screen.findByRole("button", { name: "Page 2" }));
    await screen.findByText(/Showing 26–50 of 262 record sets\./);
    expect(localStorage.getItem("udns.perPage.records")).toBe("25");
    unmount();

    const groups = await renderAs("admin", "/record-groups");
    await groups.user.selectOptions(await screen.findByLabelText("Items per page"), "50");
    await screen.findByText(/Showing 1–2 of 2 record groups\./);
    expect(localStorage.getItem("udns.perPage.groups")).toBe("50");
  });
});

describe("F22 deep-link highlighting", () => {
  it("auto-locates, highlights, and opens editor for ?highlight= across pages on RecordsPage", async () => {
    const { user } = await renderAs("admin", "/zones/big.example.net?highlight=host-250:A");
    // host-250 is beyond page 1 (first 100); RecordsPage auto-locates and highlights it.
    await screen.findByText(/Highlighted record:/);
    const highlightedRow = await waitFor(() => {
      const row = document.querySelector('tr[data-highlighted="true"]');
      expect(row).not.toBeNull();
      return row as HTMLTableRowElement;
    });
    expect(highlightedRow.textContent).toContain("host-250");
    await user.click(await screen.findByRole("button", { name: "Open editor" }));
    const dialog = await screen.findByRole("dialog", { name: "Edit host-250 A" });
    expect(dialog).toBeDefined();
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await user.click(await screen.findByRole("button", { name: "Clear highlight" }));
    await waitFor(() => {
      expect(document.querySelector('tr[data-highlighted="true"]')).toBeNull();
    });
  });

  it("highlights a record on GroupRecordsPage and preserves pending group edits", async () => {
    const { user } = await renderAs("admin", "/record-groups/std-site-01?highlight=www:A");
    await screen.findByText(/Highlighted record:/);
    await waitFor(() => {
      expect(document.querySelector('tr[data-highlighted="true"]')?.textContent).toContain("www");
    });
    await user.click(await screen.findByRole("button", { name: "Open editor" }));
    const dialog = await screen.findByRole("dialog", { name: "Edit www A" });
    await user.clear(within(dialog).getByLabelText("TTL"));
    await paste(user, within(dialog).getByLabelText("TTL"), "180");
    await user.click(within(dialog).getByRole("button", { name: "Add to pending changes" }));
    await screen.findByText("1 pending change");
  });

  it("highlights ?rule= and auto-simulates ?test= on GeneratePage ready for 1-click override", async () => {
    const { user } = await renderAs(
      "admin",
      "/zones/2.0.192.in-addr.arpa/generate?rule=gen-rev-1&test=42.2.0.192.in-addr.arpa",
    );
    await screen.findByText("Matched");
    const sim = await screen.findByRole("region", { name: "Simulation result" });
    await within(sim).findByText("host-42.example.net.");
    expect(
      await within(sim).findByRole("button", { name: "Create explicit override" }),
    ).toBeDefined();
    expect((await screen.findByLabelText<HTMLInputElement>("IP address or FQDN")).value).toBe(
      "42.2.0.192.in-addr.arpa",
    );
    await user.click(within(sim).getByRole("button", { name: "Create explicit override" }));
    await screen.findByRole("dialog", { name: "Override 42 PTR locally" });
  });

  it("auto-locates ?highlight= on RecordsPage and GroupRecordsPage when per_page=all is truncated", async () => {
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      const res = await transport(path, init);
      if (
        path.startsWith("/api/v1/zones/big.example.net/rrsets") &&
        path.includes("per_page=all") &&
        !path.includes("name=") &&
        res.ok
      ) {
        const body = (await res.json()) as { items: unknown[]; [key: string]: unknown };
        return Response.json({
          ...body,
          items: body.items.slice(0, 20),
          total_count: 262,
          total_pages: 1,
          truncated: true,
        });
      }
      if (
        path.startsWith("/api/v1/record-groups/std-site-01/rrsets") &&
        path.includes("per_page=all") &&
        !path.includes("search=") &&
        res.ok
      ) {
        const body = (await res.json()) as { items: unknown[]; [key: string]: unknown };
        return Response.json({
          ...body,
          items: [],
          total_count: 5000,
          total_pages: 1,
          truncated: true,
        });
      }
      return res;
    });

    const recordsView = await renderAs(
      "admin",
      "/zones/big.example.net?per_page=all&highlight=host-250:A",
    );
    await screen.findByText(/Highlighted record:/);
    await waitFor(() => {
      expect(document.querySelector('tr[data-highlighted="true"]')?.textContent).toContain(
        "host-250",
      );
    });
    expect(recordsView.router.state.location.search).toContain("name=host-250");
    recordsView.unmount();

    const groupView = await renderAs(
      "admin",
      "/record-groups/std-site-01?per_page=all&highlight=www:A",
    );
    await screen.findByText(/Highlighted record:/);
    await waitFor(() => {
      expect(document.querySelector('tr[data-highlighted="true"]')?.textContent).toContain("www");
    });
    expect(groupView.router.state.location.search).toContain("search=www");
  });
});

describe("F22 Domain Tree (/tree)", () => {
  it("lazily expands TLDs, zones (skipping single default view vs showing views), groups, and supports full WAI-ARIA keyboard navigation", async () => {
    const { user, container } = await renderAs("admin", "/tree");
    await screen.findByRole("heading", { level: 1, name: "Domain tree" });
    const tree = await screen.findByRole("tree", { name: "Domain tree" });

    // Keyboard navigation from root:domains -> End -> Home.
    const domainsRoot = await within(tree).findByRole("treeitem", { name: /^DNS Domains\b/ });
    domainsRoot.focus();
    fireEvent.keyDown(domainsRoot, { key: "End" });
    const endActive = document.activeElement;
    expect(endActive?.getAttribute("role")).toBe("treeitem");
    if (endActive !== null) fireEvent.keyDown(endActive, { key: "Home" });
    expect(document.activeElement).toBe(domainsRoot);

    // Expand .com -> example.com -> nested subzone shop.example.com (single default view -> skips view layer and shows hosts + linked record groups directly!).
    const comTld = await within(tree).findByRole("treeitem", { name: /^\.com\b/ });
    await user.click(comTld);
    const exampleCom = await within(tree).findByRole("treeitem", { name: /^example\.com\b/ });
    await user.click(exampleCom);
    const shopZone = await within(tree).findByRole("treeitem", { name: /^shop\.example\.com\b/ });
    await user.click(shopZone);
    // Skips "Default view" layer and directly renders hosts & Linked record groups!
    await within(tree).findByRole("treeitem", { name: /^www\b/ });
    const linkedGroups = await within(tree).findByRole("treeitem", {
      name: /^Linked record groups \(1\)/,
    });
    expect(within(tree).queryByRole("treeitem", { name: /^Default view\b/ })).toBeNull();
    await user.click(linkedGroups);
    expect(
      await within(tree).findByRole("treeitem", { name: /^std-site-01 Group\b/ }),
    ).toBeDefined();

    // Expand .net -> example.net (has Default + internal views -> shows Views layer!).
    const netTld = await within(tree).findByRole("treeitem", { name: /^\.net\b/ });
    await user.click(netTld);
    const exNet = await within(tree).findByRole("treeitem", { name: /^example\.net\b/ });
    exNet.focus();
    fireEvent.keyDown(exNet, { key: "ArrowRight" });
    const defaultViewNode = await within(tree).findByRole("treeitem", { name: /^Default view\b/ });
    await within(tree).findByRole("treeitem", { name: /^internal View\b/ });

    // ArrowRight on already-expanded node enters first child; ArrowLeft collapses and climbs back.
    fireEvent.keyDown(exNet, { key: "ArrowRight" });
    expect(document.activeElement).toBe(defaultViewNode);
    fireEvent.keyDown(defaultViewNode, { key: "ArrowLeft" });
    expect(document.activeElement).toBe(exNet);

    // Expand big.example.net (nested subzone under example.net) -> test Load more children pagination.
    const bigZone = await within(tree).findByRole("treeitem", { name: /^big\.example\.net\b/ });
    await user.click(bigZone);
    const loadMore = await within(tree).findByRole("treeitem", {
      name: /Load more children/,
    });
    await user.click(loadMore);
    await within(tree).findByRole("treeitem", { name: /^host-101\b/ });

    // Expand Record groups -> std-site-01 -> shows Records and Linked domains.
    const groupsBranch = await within(tree).findByRole("treeitem", { name: /^Record groups\b/ });
    expect(groupsBranch).toBeDefined();
    const grpItems = await within(tree).findAllByRole("treeitem", { name: /^std-site-01\b/ });
    const rootStdGrp = grpItems.at(-1);
    expect(rootStdGrp).toBeDefined();
    if (rootStdGrp !== undefined) await user.click(rootStdGrp);
    await within(tree).findByRole("treeitem", { name: /^Records \(/ });
    await within(tree).findByRole("treeitem", { name: /^Linked domains \(2\)/ });

    // Quick filter highlights and auto-expands matching nested subzone corp.example.net.
    await paste(user, await screen.findByLabelText("Filter tree"), "corp.example.net");
    await within(tree).findByRole("treeitem", { name: /^corp\.example\.net\b/ });
    await user.click(await screen.findByRole("button", { name: "Clear filter" }));

    expect(await seriousViolations(container)).toEqual([]);
  });

  it("aborts in-flight zone tree fetch when collapsing a zone node", async () => {
    const { transport } = transportModule;
    let aborted = false;
    vi.spyOn(transportModule, "transport").mockImplementation((path, init) => {
      if (path.startsWith("/api/v1/tree/zone/example.org")) {
        return new Promise<Response>((_resolve, reject) => {
          init.signal?.addEventListener("abort", () => {
            aborted = true;
            reject(new DOMException("Aborted", "AbortError"));
          });
        });
      }
      return transport(path, init);
    });

    const { user } = await renderAs("admin", "/tree");
    const tree = await screen.findByRole("tree", { name: "Domain tree" });
    const orgTld = await within(tree).findByRole("treeitem", { name: /^\.org\b/ });
    await user.click(orgTld);
    const exOrg = await within(tree).findByRole("treeitem", { name: /^example\.org\b/ });

    // Expand -> starts pending fetch.
    await user.click(exOrg);
    await within(exOrg).findByText("Loading…");
    // Collapse immediately -> aborts the in-flight request!
    await user.click(exOrg);
    await waitFor(() => {
      expect(aborted).toBe(true);
    });
  });

  it("enforces multi-tenant isolation in Domain Tree for viewer accounts", async () => {
    const { user } = await renderAs("viewer", "/tree");
    const tree = await screen.findByRole("tree", { name: "Domain tree" });
    // viewer can only see example.net and example.org (no .com TLD, no hidden zones!).
    expect(within(tree).queryByRole("treeitem", { name: /^\.com\b/ })).toBeNull();
    const stdGroup = await within(tree).findByRole("treeitem", { name: /^std-site-01\b/ });
    await user.click(stdGroup);
    // std-site-01 is attached to shop.example.com and tenant-001.example.net, neither visible to viewer.
    await within(tree).findByRole("treeitem", { name: /^Linked domains \(0\)/ });
  });

  it("resets expanded branches cleanly when toggling Include disabled in Domain Tree", async () => {
    const { user } = await renderAs("admin", "/tree");
    const tree = await screen.findByRole("tree", { name: "Domain tree" });

    // Expand a zone and a record group first.
    await user.click(await within(tree).findByRole("treeitem", { name: /^\.com\b/ }));
    await user.click(await within(tree).findByRole("treeitem", { name: /^example\.com\b/ }));
    await user.click(await within(tree).findByRole("treeitem", { name: /^shop\.example\.com\b/ }));
    await within(tree).findByRole("treeitem", { name: /^www\b/ });
    const grp = (await within(tree).findAllByRole("treeitem", { name: /^std-site-01\b/ })).at(-1);
    expect(grp).toBeDefined();
    if (grp !== undefined) await user.click(grp);
    await within(tree).findByRole("treeitem", { name: /^Records \(/ });

    // Toggle Include disabled -> collapsed cleanly with no orphaned aria-expanded="true" nodes.
    await user.click(await screen.findByLabelText("Include disabled"));
    await waitFor(async () => {
      const freshTree = await screen.findByRole("tree", { name: "Domain tree" });
      const comNode = within(freshTree).getByRole("treeitem", { name: /^\.com\b/ });
      expect(comNode.getAttribute("aria-expanded")).toBe("false");
    });
    const treeAfter = await screen.findByRole("tree", { name: "Domain tree" });
    const comAfter = await within(treeAfter).findByRole("treeitem", { name: /^\.com\b/ });
    const grpAfter = await within(treeAfter).findByRole("treeitem", { name: /^std-site-01\b/ });
    expect(grpAfter.getAttribute("aria-expanded")).toBe("false");
    expect(within(treeAfter).queryByRole("treeitem", { name: /^shop\.example\.com\b/ })).toBeNull();
    expect(within(treeAfter).queryByRole("treeitem", { name: /^Records \(/ })).toBeNull();

    // Re-expanding fetches fresh data cleanly under the new filter.
    await user.click(comAfter);
    await user.click(await within(treeAfter).findByRole("treeitem", { name: /^example\.com\b/ }));
    await user.click(
      await within(treeAfter).findByRole("treeitem", { name: /^shop\.example\.com\b/ }),
    );
    await within(treeAfter).findByRole("treeitem", { name: /^www\b/ });
  });

  it("supports ArrowDown, ArrowUp, Space, and Enter keyboard controls in Domain Tree", async () => {
    await renderAs("admin", "/tree");
    const tree = await screen.findByRole("tree", { name: "Domain tree" });
    const domainsRoot = await within(tree).findByRole("treeitem", { name: /^DNS Domains\b/ });
    const comTld = await within(tree).findByRole("treeitem", { name: /^\.com\b/ });

    domainsRoot.focus();
    fireEvent.keyDown(domainsRoot, { key: "ArrowDown" });
    expect(document.activeElement).toBe(comTld);

    fireEvent.keyDown(comTld, { key: "ArrowUp" });
    expect(document.activeElement).toBe(domainsRoot);

    fireEvent.keyDown(domainsRoot, { key: "ArrowDown" });
    expect(document.activeElement).toBe(comTld);

    // Space selects without expanding; Enter expands the node.
    fireEvent.keyDown(comTld, { key: " " });
    expect(comTld.getAttribute("aria-selected")).toBe("true");
    expect(comTld.getAttribute("aria-expanded")).toBe("false");

    fireEvent.keyDown(comTld, { key: "Enter" });
    expect(comTld.getAttribute("aria-expanded")).toBe("true");
    await within(tree).findByRole("treeitem", { name: /^example\.com\b/ });
  });

  it("retries load-more pagination from the inspector Try again button after a transient failure", async () => {
    const { transport } = transportModule;
    let cursorCalls = 0;
    vi.spyOn(transportModule, "transport").mockImplementation((path, init) => {
      if (path.startsWith("/api/v1/tree/zone/big.example.net") && path.includes("cursor=")) {
        cursorCalls += 1;
        if (cursorCalls === 1) {
          return Promise.resolve(
            Response.json(
              {
                type: "https://udns-server.invalid/problems/internal",
                title: "Temporary error",
                status: 500,
                detail: "Temporary backend error while loading children.",
                code: "internal",
              },
              { status: 500, headers: { "Content-Type": "application/problem+json" } },
            ),
          );
        }
      }
      return transport(path, init);
    });

    const { user } = await renderAs("admin", "/tree");
    const tree = await screen.findByRole("tree", { name: "Domain tree" });
    await user.click(await within(tree).findByRole("treeitem", { name: /^\.net\b/ }));
    await user.click(await within(tree).findByRole("treeitem", { name: /^example\.net\b/ }));
    await user.click(await within(tree).findByRole("treeitem", { name: /^big\.example\.net\b/ }));

    const loadMore = await within(tree).findByRole("treeitem", { name: /Load more children/ });
    await user.click(loadMore);

    const inspector = await screen.findByRole("complementary", { name: "Selected node details" });
    await within(inspector).findByText("Could not expand node");
    await user.click(await within(inspector).findByRole("button", { name: "Try again" }));
    await within(tree).findByRole("treeitem", { name: /^host-101\b/ });
    expect(cursorCalls).toBe(2);
  });
});

describe("F22 Global Header Search and /search page", () => {
  it("focuses header search on / (outside inputs) and Ctrl+K, aborts stale in-flight queries, and navigates to /search", async () => {
    const { transport } = transportModule;
    let abortedCount = 0;
    let firstQuerySeen = false;
    vi.spyOn(transportModule, "transport").mockImplementation((path, init) => {
      if (path.startsWith("/api/v1/search/records") && path.includes("q=first")) {
        firstQuerySeen = true;
        return new Promise<Response>((_resolve, reject) => {
          init.signal?.addEventListener("abort", () => {
            abortedCount += 1;
            reject(new DOMException("Aborted", "AbortError"));
          });
        });
      }
      return transport(path, init);
    });

    const { user } = await renderAs("admin", "/zones");
    await screen.findByRole("heading", { level: 1, name: "Zones" });
    const globalInput = await screen.findByLabelText<HTMLInputElement>(
      "Search all records (shortcut / or Ctrl+K)",
    );

    // Typing "/" inside another input must NOT steal focus to global search.
    const zoneFilter = await screen.findByLabelText<HTMLInputElement>("Find a zone");
    zoneFilter.focus();
    fireEvent.keyDown(zoneFilter, { key: "/" });
    expect(document.activeElement).toBe(zoneFilter);

    // Pressing "/" on document body focuses global search.
    zoneFilter.blur();
    fireEvent.keyDown(document.body, { key: "/" });
    expect(document.activeElement).toBe(globalInput);

    // Pressing Ctrl+K and Cmd+K also focus global search.
    globalInput.blur();
    fireEvent.keyDown(document.body, { key: "k", ctrlKey: true });
    expect(document.activeElement).toBe(globalInput);
    globalInput.blur();
    fireEvent.keyDown(document.body, { key: "k", metaKey: true });
    expect(document.activeElement).toBe(globalInput);

    // Typing a query triggers debounced search; typing a second query aborts the in-flight first request!
    await paste(user, globalInput, "first");
    await waitFor(() => {
      expect(firstQuerySeen).toBe(true);
    });
    await user.clear(globalInput);
    await paste(user, globalInput, "www.example.net");
    await waitFor(() => {
      expect(abortedCount).toBeGreaterThanOrEqual(1);
    });

    const dropdown = await screen.findByRole("region", { name: "Quick search results" });
    await within(dropdown).findByText("192.0.2.10");
    await user.click(await within(dropdown).findByRole("link", { name: /View all/ }));
    await screen.findByRole("heading", { level: 1, name: "Search records" });
    await screen.findByRole("table", { name: "Search results" });
  });

  it("supports exact, wildcard, regex, scope=value, $GENERATE deep-link, 422 invalid_regex, and multi-tenant isolation on /search", async () => {
    const { user, container, unmount } = await renderAs("admin", "/search");
    await screen.findByRole("heading", { level: 1, name: "Search records" });

    // 1. Wildcard query.
    await paste(user, await screen.findByLabelText("Query"), "www.*.net");
    await user.click(await screen.findByRole("button", { name: "Search" }));
    await screen.findByText("Wildcard", { selector: "strong" });
    const table = await screen.findByRole("table", { name: "Search results" });
    expect(
      (await within(table).findAllByRole("link", { name: "www.example.net" })).length,
    ).toBeGreaterThan(0);

    // 2. Scope=value finds records by IP address.
    await user.selectOptions(await screen.findByLabelText("Scope"), "value");
    await user.clear(await screen.findByLabelText("Query"));
    await paste(user, await screen.findByLabelText("Query"), "192.0.2.80");
    await user.click(await screen.findByRole("button", { name: "Search" }));
    expect(
      (
        await within(await screen.findByRole("table", { name: "Search results" })).findAllByRole(
          "link",
          { name: "api.example.net" },
        )
      ).length,
    ).toBeGreaterThan(0);

    // 3. $GENERATE synthetic match deep-links to /zones/.../generate?rule=&test=.
    await user.selectOptions(await screen.findByLabelText("Scope"), "name");
    await user.selectOptions(await screen.findByLabelText("Source"), "generate");
    await user.clear(await screen.findByLabelText("Query"));
    await paste(user, await screen.findByLabelText("Query"), "app-5.example.net");
    await user.click(await screen.findByRole("button", { name: "Search" }));
    const genLink = await within(
      await screen.findByRole("table", { name: "Search results" }),
    ).findByRole<HTMLAnchorElement>("link", { name: "app-5.example.net" });
    expect(genLink.getAttribute("href")).toContain("/zones/example.net/generate");
    expect(genLink.getAttribute("href")).toContain("rule=gen-fwd-1");
    expect(genLink.getAttribute("href")).toContain("test=app-5.example.net");

    // 4. Invalid regex returns 422 invalid_regex with clear error notice.
    await user.selectOptions(await screen.findByLabelText("Source"), "all");
    await user.selectOptions(await screen.findByLabelText("Match mode"), "regex");
    await user.clear(await screen.findByLabelText("Query"));
    await paste(user, await screen.findByLabelText("Query"), "(?=bad)[unclosed");
    await user.click(await screen.findByRole("button", { name: "Search" }));
    await screen.findByText("Invalid regular expression");
    expect(await seriousViolations(container)).toEqual([]);

    // 5. Multi-tenant isolation: viewer searching a hidden zone gets empty results (zero oracle).
    unmount();
    const viewerView = await renderAs("viewer", "/search?q=shop.example.com&match=exact");
    await within(viewerView.container).findByText(/No visible records matched/);
    expect(await seriousViolations(viewerView.container)).toEqual([]);
  });
});
