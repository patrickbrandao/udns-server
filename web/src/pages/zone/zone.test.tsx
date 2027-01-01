import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import {
  createMemoryRouter,
  MemoryRouter,
  Outlet,
  Route,
  RouterProvider,
  Routes,
} from "react-router";
import { describe, expect, it, vi } from "vitest";
import { api } from "../../api/client";
import type { Change, RestoreTarget, Zone } from "../../api/types";
import * as transportModule from "../../api/transport";
import { scenario } from "../../mock/scenario";
import { simulatedPassword } from "../../mock/state";
import { SessionContext } from "../../session/context";
import { SessionProvider } from "../../session/SessionProvider";
import { seriousViolations } from "../../test/axe";
import { paste, renderAs } from "../../test/render";
import { NotifyProvider } from "../../ui/NotifyProvider";
import { UnsavedProvider } from "../../ui/UnsavedProvider";
import * as untrustedModule from "../../untrusted";
import { raw, untrusted, type Trusted } from "../../untrusted";
import type { ZoneOutlet } from "./context";
import { useDrafts } from "./drafts";
import { RecordsPage } from "./RecordsPage";
import { RestoreDialog } from "./RestoreDialog";

const button = (name: string | RegExp) => screen.findByRole("button", { name });
const inDialog = async (name?: string) =>
  within(await screen.findByRole("dialog", name === undefined ? {} : { name }));
const row = (name: string) => {
  const found = screen.getByRole("checkbox", { name: `Select ${name}` }).closest("tr");
  if (found === null) throw new Error(`no row ${name}`);
  return within(found);
};

describe("records", () => {
  it("shows a reader the records, the inactive ones with the reason, and no action", async () => {
    await renderAs("viewer", "/zones/example.net");
    expect(await screen.findByText(/A at this name was saved later/)).toBeDefined();
    expect(screen.queryByRole("button", { name: /Edit|Delete|Add/ })).toBeNull();
    expect(screen.queryByRole("link", { name: /TSIG|Settings/ })).toBeNull();
  });

  it("filters by name, type and state", async () => {
    const { user, router } = await renderAs("editor", "/zones/example.net?type=MX");
    await screen.findByText("10 mx1.example.net.");
    expect(screen.queryByText("status.example.org.")).toBeNull();
    await user.selectOptions(screen.getByLabelText("Type"), "");
    await user.click(screen.getByLabelText("Only inactive (1)"));
    await screen.findByText("Showing 1–1 of 1 record set.");
    await user.click(screen.getByLabelText("Only inactive (1)"));
    await user.type(screen.getByLabelText("Name"), "zzz");
    await screen.findByText("No record set matches this filter.");
    expect(router.state.location.search).toBe("?name=zzz");
  });

  it("shows a newly saved set before the list reloads only when it matches the active filters", async () => {
    const addSet = async (
      user: Awaited<ReturnType<typeof renderAs>>["user"],
      name: string,
      type: "A" | "MX",
    ) => {
      await user.click(await button("Add record set"));
      const dialog = await inDialog("New record set");
      await paste(user, dialog.getByLabelText("Name"), name);
      await user.selectOptions(dialog.getByLabelText("Type"), type);
      if (type === "A") {
        await paste(user, dialog.getByLabelText("IPv4 address"), "192.0.2.55");
      } else {
        await paste(user, dialog.getByLabelText("Mail server"), "mx9.example.net.");
      }
      await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));
    };
    const holdNextList = () => {
      const { transport } = transportModule;
      const releases: (() => void)[] = [];
      const spy = vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
        if (path.includes("/rrsets") && (init.method ?? "GET") === "GET") {
          await new Promise<void>((resolve) => {
            releases.push(resolve);
          });
        }
        return transport(path, init);
      });
      return () => {
        spy.mockRestore();
        for (const release of releases) release();
      };
    };

    // 1. Type filter: MX hides newly saved A and shows newly saved MX.
    let rendered = await renderAs("editor", "/zones/example.net?type=MX");
    await screen.findByText("10 mx1.example.net.");
    await addSet(rendered.user, "only-a", "A");
    await addSet(rendered.user, "fresh-mx", "MX");
    let release = holdNextList();
    await rendered.user.click(await button("Save changes"));
    await screen.findByText("2 changes saved.");
    expect(row("fresh-mx MX").getByText("10 mx9.example.net.")).toBeDefined();
    expect(screen.queryByRole("checkbox", { name: "Select only-a A" })).toBeNull();
    release();
    rendered.unmount();

    // 2. Inactive filter: hides newly saved active set.
    rendered = await renderAs("editor", "/zones/example.net?inactive=true");
    await screen.findByText("Showing 1–1 of 1 record set.");
    await addSet(rendered.user, "fresh-active", "A");
    release = holdNextList();
    await rendered.user.click(await button("Save changes"));
    await screen.findByText("1 change saved.");
    expect(screen.queryByRole("checkbox", { name: "Select fresh-active A" })).toBeNull();
    release();
    rendered.unmount();

    // 3. Name filter (case-insensitive): shows matching name and hides non-matching name.
    rendered = await renderAs("editor", "/zones/example.net?name=WWW");
    await screen.findByRole("checkbox", { name: "Select www A" });
    await addSet(rendered.user, "www2", "A");
    await addSet(rendered.user, "other", "A");
    release = holdNextList();
    await rendered.user.click(await button("Save changes"));
    await screen.findByText("2 changes saved.");
    expect(row("www2 A").getByText("192.0.2.55")).toBeDefined();
    expect(screen.queryByRole("checkbox", { name: "Select other A" })).toBeNull();
    release();
  });

  it("saves several changes as one batch", async () => {
    const { user } = await renderAs("editor", "/zones/example.net");
    await user.click(await button("Delete status CNAME"));
    expect(row("status CNAME").getByText("To be deleted")).toBeDefined();

    await user.click(await button("Edit @ MX"));
    let dialog = await inDialog("Edit @ MX");
    const [preference] = dialog.getAllByLabelText("Preference");
    if (!preference) throw new Error("no field");
    await user.clear(preference);
    await user.type(preference, "5");
    await user.click(dialog.getByRole("button", { name: "Remove record 2" }));
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));

    await user.click(await button("Add record set"));
    dialog = await inDialog("New record set");
    await paste(user, dialog.getByLabelText("Name"), "mail");
    await user.selectOptions(dialog.getByLabelText("Type"), "CNAME");
    await user.type(dialog.getByLabelText("Target"), "www");
    expect(dialog.getByText("Means www.example.net.")).toBeDefined();
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));

    expect(await screen.findByText("3 pending changes")).toBeDefined();
    await user.click(await button("Review"));
    dialog = await inDialog("Review pending changes");
    expect(dialog.getByText("5 mx1.example.net.")).toBeDefined();
    await user.click(dialog.getByRole("button", { name: "Save 3 changes" }));
    expect(await screen.findByText("3 changes saved.")).toBeDefined();
    await waitFor(() => {
      expect(row("mail CNAME").getByText("www.example.net.")).toBeDefined();
    });
    expect(screen.queryByRole("button", { name: "Edit status CNAME" })).toBeNull();
  });

  // Only the sets that it needs: each step draws the whole list and looks for names in all of it,
  // which with every set of the zone takes more than half of the time.
  it("shows the current value beside the typed one when somebody else saved first", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    await user.click(await button("Edit www A"));
    let dialog = await inDialog();
    await user.clear(dialog.getByLabelText("TTL"));
    await paste(user, dialog.getByLabelText("TTL"), "120");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));
    await user.click(await button("Delete www AAAA"));
    scenario.set({ conflictNext: true });
    await user.click(await button("Save changes"));

    dialog = await inDialog("Review pending changes");
    expect(dialog.getByText("2 changes need a decision. Your values are kept.")).toBeDefined();
    const mine = within(dialog.getByRole("region", { name: "Your value of www A" }));
    const theirs = within(dialog.getByRole("region", { name: "Current value of www A" }));
    expect(mine.getByText(/TTL 120/)).toBeDefined();
    expect(theirs.getByText(/TTL 900/)).toBeDefined();
    expect(await seriousViolations(screen.getByRole("dialog"))).toEqual([]);

    await user.click(dialog.getByRole("button", { name: "Keep the current value of www AAAA" }));
    await user.click(mine.getByRole("button", { name: "Edit your value of www A" }));
    dialog = await inDialog("Edit www A");
    expect(dialog.getByText(/saved by admin/)).toBeDefined();
    expect(dialog.getByLabelText("TTL").getAttribute("value")).toBe("120");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));
    dialog = await inDialog("Review pending changes");
    await user.click(dialog.getByRole("button", { name: "Save 1 change" }));
    expect(await screen.findByText("1 change saved.")).toBeDefined();
  });

  it("draws again only the row that is selected, as there may be thousands", async () => {
    const { user } = await renderAs("admin", "/zones/big.example.net");
    const first = await screen.findByRole("checkbox", { name: "Select host-001 A" });
    const drawn = vi.spyOn(untrustedModule, "plain");
    const names = () =>
      new Set(drawn.mock.calls.flatMap(([name]) => /^host-\d+/.exec(raw(name) as never) ?? []));
    await user.click(first);
    await screen.findByText("1 selected");
    expect([...names()]).toEqual(["host-001"]);
    drawn.mockClear();
    await user.click(await button("Delete host-002 A"));
    await screen.findByText("1 pending change");
    expect([...names()].filter((name) => name > "host-002")).toEqual([]);
  });

  describe("while a save is in progress", () => {
    /** Holds the answer to each save, after the server made it, until the test releases it. */
    function holdSaves() {
      const { transport } = transportModule;
      const sent: Trusted<Change>[][] = [];
      let release = (): void => undefined;
      vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
        const answer = await transport(path, init);
        if (!path.endsWith("/batches")) return answer;
        sent.push((JSON.parse(init.body as string) as { changes: Trusted<Change>[] }).changes);
        await new Promise<void>((resolve) => {
          release = resolve;
        });
        return answer;
      });
      const held = async (count: number) => {
        await waitFor(() => {
          expect(sent).toHaveLength(count);
        });
      };
      return {
        sent,
        held,
        release: () => {
          release();
        },
      };
    }
    const changeTtl = async (user: Awaited<ReturnType<typeof renderAs>>["user"], ttl: string) => {
      await user.click(await button("Edit www A"));
      const dialog = await inDialog("Edit www A");
      await user.clear(dialog.getByLabelText("TTL"));
      await paste(user, dialog.getByLabelText("TTL"), ttl);
      return dialog;
    };
    const add = "Add to pending changes";

    it("keeps a change that was added meanwhile, and saves it next", async () => {
      const { user } = await renderAs("editor", "/zones/example.net?name=www");
      const saves = holdSaves();
      await user.click((await changeTtl(user, "120")).getByRole("button", { name: add }));
      await user.click(await button("Save changes"));
      await saves.held(1);
      await user.click(await button("Delete www AAAA"));
      await screen.findByText("2 pending changes");
      saves.release();
      await screen.findByText("1 change saved.");
      expect(screen.getByText("1 pending change")).toBeDefined();
      expect(row("www AAAA").getByText("To be deleted")).toBeDefined();
      expect(row("www A").queryByText("Changed")).toBeNull();
      await user.click(await button("Save changes"));
      await saves.held(2);
      saves.release();
      await waitFor(() => {
        expect(screen.queryByText("1 pending change")).toBeNull();
      });
      expect(
        saves.sent.map((changes) => changes.map((c) => `${c.op} ${c.name} ${c.type}`)),
      ).toEqual([["put www A"], ["delete www AAAA"]]);
      await waitFor(() => {
        expect(screen.queryByRole("button", { name: "Edit www AAAA" })).toBeNull();
      });
    });

    it("keeps another value of the set that is being saved, without a conflict", async () => {
      const { user } = await renderAs("editor", "/zones/example.net?name=www");
      const saves = holdSaves();
      await user.click((await changeTtl(user, "120")).getByRole("button", { name: add }));
      await user.click(await button("Save changes"));
      await saves.held(1);
      await user.click((await changeTtl(user, "240")).getByRole("button", { name: add }));
      saves.release();
      await screen.findByText("1 change saved.");
      expect(screen.getByText("1 pending change")).toBeDefined();
      await user.click(await button("Save changes"));
      await saves.held(2);
      saves.release();
      await waitFor(() => {
        expect(screen.queryByText("1 pending change")).toBeNull();
      });
      expect(screen.queryByRole("dialog")).toBeNull();
      const { signal } = new AbortController();
      const { items } = await api.rrsets("example.net", { search: "www", type: "A" }, null, signal);
      expect(items[0]?.ttl).toBe(240);
    });

    it("keeps what is being typed in a form, which starts from what was saved", async () => {
      const { user } = await renderAs("editor", "/zones/example.net?name=www");
      const saves = holdSaves();
      await user.click((await changeTtl(user, "120")).getByRole("button", { name: add }));
      await user.click(await button("Save changes"));
      await saves.held(1);
      const form = await changeTtl(user, "240");
      saves.release();
      await screen.findByText("1 change saved.");
      expect(form.getByLabelText("TTL").getAttribute("value")).toBe("240");
      await user.click(form.getByRole("button", { name: add }));
      await screen.findByText("1 pending change");
      await user.click(await button("Save changes"));
      await saves.held(2);
      saves.release();
      await waitFor(() => {
        expect(screen.queryByText("1 pending change")).toBeNull();
      });
      expect(screen.queryByRole("dialog")).toBeNull();
    });

    type User = Awaited<ReturnType<typeof renderAs>>["user"];
    const { signal } = new AbortController();
    const ttlOf = async (type: string) =>
      (await api.rrsets("example.net", { search: "www", type }, null, signal)).items[0]?.ttl;
    const bar = () => screen.queryByRole("region", { name: "Pending changes" });

    /** Every way to go back to what there was, with one change (www A, TTL 300 to 120) on its way. */
    it.each<[string, (user: User) => Promise<void>]>([
      [
        "types the value that there was",
        async (user) => {
          await user.click((await changeTtl(user, "300")).getByRole("button", { name: add }));
        },
      ],
      [
        "undoes the change",
        async (user) => {
          await user.click(await button("Undo the change to www A"));
        },
      ],
      [
        "undoes it in the review",
        async (user) => {
          await user.click(await button("Review"));
          const review = await inDialog("Review pending changes");
          await user.click(review.getByRole("button", { name: "Undo the change to www A" }));
          await user.click(review.getByRole("button", { name: "Close" }));
        },
      ],
      [
        "discards everything",
        async (user) => {
          await user.click(await button("Discard all"));
          const question = await inDialog("Discard what was not saved?");
          await user.click(question.getByRole("button", { name: "Discard" }));
        },
      ],
    ])("does not lose that the person %s", async (_, goBack) => {
      const { user } = await renderAs("editor", "/zones/example.net?name=www");
      expect(await ttlOf("A")).toBe(300);
      const saves = holdSaves();
      await user.click((await changeTtl(user, "120")).getByRole("button", { name: add }));
      await user.click(await button("Save changes"));
      await saves.held(1);
      await goBack(user);
      saves.release();
      await screen.findByText("1 change saved.");
      await screen.findByText("1 pending change");
      // What is there, and what it goes back to.
      expect(row("www A").getByText("TTL 120")).toBeDefined();
      expect(row("www A").getByText("TTL 300")).toBeDefined();
      await user.click(await button("Save changes"));
      await saves.held(2);
      saves.release();
      await waitFor(() => {
        expect(bar()).toBeNull();
      });
      expect(await ttlOf("A")).toBe(300);
    });

    /** Holds the readings of the list that begin from now on, or makes them fail. */
    function holdList(what: "slow" | "failing") {
      const current = transportModule.transport;
      vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
        if (!path.includes("/rrsets?")) return current(path, init);
        if (what === "failing") throw new TypeError("Failed to fetch");
        return new Promise(() => undefined);
      });
    }

    it.each(["slow", "failing"] as const)(
      "shows what was saved, and starts from it, when the next reading is %s",
      async (what) => {
        const { user } = await renderAs("editor", "/zones/example.net?name=www");
        await user.click(await button("Edit www A"));
        const form = await inDialog("Edit www A");
        const [address] = form.getAllByLabelText("IPv4 address");
        if (address === undefined) throw new Error("no field");
        await user.clear(address);
        await paste(user, address, "192.0.2.200");
        await user.click(form.getByRole("button", { name: add }));
        holdList(what);
        await user.click(await button("Save changes"));
        await screen.findByText("1 change saved.");
        expect(row("www A").getByText("192.0.2.200")).toBeDefined();
        await user.click((await changeTtl(user, "120")).getByRole("button", { name: add }));
        await user.click(await button("Save changes"));
        await waitFor(() => {
          expect(bar()).toBeNull();
        });
        vi.restoreAllMocks();
        const { items } = await api.rrsets("example.net", { search: "www" }, null, signal);
        const set = items.find(({ type }) => type === "A");
        expect(set?.ttl).toBe(120);
        expect(set?.records.map(raw)).toContain("192.0.2.200");
      },
    );

    it("reads the list again after it, with what somebody else did", async () => {
      const { user } = await renderAs("editor", "/zones/example.net?name=www");
      await user.click((await changeTtl(user, "120")).getByRole("button", { name: add }));
      const { items } = await api.rrsets("example.net", { search: "www" }, null, signal);
      const other = items.find(({ type }) => type === "AAAA");
      if (other === undefined) throw new Error("no set");
      const { name, type, version, records } = other;
      await api.saveBatch("example.net", [
        { op: "put", name: raw(name), type, version, ttl: 4321, records: records.map(raw) },
      ]);
      await user.click(await button("Save changes"));
      await waitFor(() => {
        expect(row("www AAAA").getByText("4321")).toBeDefined();
      });
      expect(row("www A").getByText("120")).toBeDefined();
    });

    it("says that what was undone waits, and asks before it is lost", async () => {
      const { user } = await renderAs("editor", "/zones/example.net?name=www");
      const saves = holdSaves();
      await user.click((await changeTtl(user, "120")).getByRole("button", { name: add }));
      await user.click(await button("Save changes"));
      await saves.held(1);
      await user.click(await button("Undo the change to www A"));
      expect(screen.getByText("Undone while it was being saved")).toBeDefined();
      expect(screen.queryByRole("button", { name: "Discard all" })).toBeNull();
      await user.click(screen.getByRole("link", { name: "Zones" }));
      const question = await inDialog("Discard what was not saved?");
      expect(question.getByText("1 change to example.net")).toBeDefined();
      await user.click(question.getByRole("button", { name: "Keep editing" }));
      saves.release();
      await screen.findByText("1 pending change");
      expect(row("www A").getByText("Back to what it was")).toBeDefined();
    });

    it("forgets what was undone when the save is refused", async () => {
      const { user } = await renderAs("editor", "/zones/example.net?name=www");
      scenario.set({ conflictNext: true });
      const saves = holdSaves();
      await user.click((await changeTtl(user, "120")).getByRole("button", { name: add }));
      await user.click(await button("Save changes"));
      await saves.held(1);
      await user.click(await button("Undo the change to www A"));
      saves.release();
      const review = await inDialog("Review pending changes");
      expect(review.getByText("There are no pending changes.")).toBeDefined();
      await user.click(review.getByRole("button", { name: "Close" }));
      expect(bar()).toBeNull();
      // The value of somebody else is on the list.
      await waitFor(() => {
        expect(row("www A").getByText("900")).toBeDefined();
      });
    });

    it("takes back a new set that was made without an answer", async () => {
      const { user } = await renderAs("editor", "/zones/example.net?name=fresh");
      await user.click(await button("Add record set"));
      const form = await inDialog("New record set");
      await paste(user, form.getByLabelText("Name"), "fresh");
      await paste(user, form.getByLabelText("IPv4 address"), "192.0.2.9");
      await user.click(form.getByRole("button", { name: add }));
      const { transport } = transportModule;
      let lose: (() => void) | undefined;
      const spy = vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
        const answer = await transport(path, init);
        if (!path.endsWith("/batches")) return answer;
        return new Promise((_resolve, reject) => {
          lose = () => {
            reject(new TypeError("Failed to fetch"));
          };
        });
      });
      await user.click(await button("Save changes"));
      await waitFor(() => {
        expect(lose).toBeDefined();
      });
      await user.click(await button("Undo the new fresh A"));
      spy.mockRestore();
      lose?.();
      const review = await inDialog("Review pending changes");
      await review.findByText("The changes may have been saved");
      expect(review.getByText("Back to what it was")).toBeDefined();
      expect(review.getByText("No record set")).toBeDefined();
      await user.click(review.getByRole("button", { name: "Save 1 change" }));
      const mine = within(await review.findByRole("region", { name: "Your value of fresh A" }));
      expect(mine.getByText("Delete the record set")).toBeDefined();
      await user.click(mine.getByRole("button", { name: "Use your value of fresh A" }));
      await user.click(review.getByRole("button", { name: "Save 1 change" }));
      await screen.findByText("1 change saved.");
      const { items } = await api.rrsets("example.net", { search: "fresh" }, null, signal);
      expect(items).toEqual([]);
    });

    it("is not sent twice from another visit to the page", async () => {
      const { user } = await renderAs("editor", "/zones/example.net?name=www");
      const saves = holdSaves();
      await user.click((await changeTtl(user, "120")).getByRole("button", { name: add }));
      await user.click(await button("Save changes"));
      await saves.held(1);
      await user.click(screen.getByRole("link", { name: "History" }));
      await user.click(await screen.findByRole("link", { name: "Records (1 pending)" }));
      await user.click(await button("Saving…"));
      saves.release();
      await waitFor(() => {
        expect(bar()).toBeNull();
      });
      expect(saves.sent).toHaveLength(1);
    });
  });

  it("asks for a decision before it sends again what is in conflict", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    await user.click(await button("Delete www AAAA"));
    scenario.set({ conflictNext: true });
    await user.click(await button("Save changes"));
    let review = await inDialog("Review pending changes");
    await user.click(review.getByRole("button", { name: "Close" }));
    const spy = vi.spyOn(transportModule, "transport");
    await user.click(await button("Save changes"));
    review = await inDialog("Review pending changes");
    expect(review.getByRole("button", { name: "Use your value of www AAAA" })).toBeDefined();
    expect(spy.mock.calls.filter(([path]) => path.endsWith("/batches"))).toEqual([]);
  });

  /** Deletes www AAAA and gives www A another TTL, and saves them with the answer lost. */
  async function saveWithoutAnswer() {
    const { user, router } = await renderAs("editor", "/zones/example.net?name=www");
    await user.click(await button("Delete www AAAA"));
    await user.click(await button("Edit www A"));
    const form = await inDialog();
    await user.clear(form.getByLabelText("TTL"));
    await paste(user, form.getByLabelText("TTL"), "120");
    await user.click(form.getByRole("button", { name: "Add to pending changes" }));
    scenario.set({ loseNext: true });
    await user.click(await button("Save changes"));
    const review = await inDialog("Review pending changes");
    await review.findByText("The changes may have been saved");
    return { user, router, review };
  }
  const { signal } = new AbortController();
  const stored = async (type: string, name = "www") =>
    (await api.rrsets("example.net", { search: name, type }, null, signal)).items[0];
  /** What somebody else saves meanwhile. */
  const interfere = async (type: string, ttl: number) => {
    const set = await stored(type);
    const version = set?.version ?? null;
    const records = [raw(type === "A" ? "192.0.2.77" : "2001:db8::77")];
    await api.saveBatch("example.net", [
      { op: "put", name: raw("www"), type, version, ttl, records },
    ]);
  };

  it("says that the changes were already saved when they are sent again", async () => {
    const { user, review } = await saveWithoutAnswer();
    const version = (await stored("A"))?.version;
    await user.click(review.getByRole("button", { name: "Save 2 changes" }));
    await screen.findByText("They were already saved.");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.queryByRole("region", { name: "Pending changes" })).toBeNull();
    expect((await stored("A"))?.version).toBe(version);
  });

  it("does not save over what somebody else did after an attempt without an answer", async () => {
    const { user, review } = await saveWithoutAnswer();
    await interfere("A", 777);
    await user.click(review.getByRole("button", { name: "Save 2 changes" }));
    // One of them is as it was sent: only the other one needs a decision.
    await review.findByText("1 change was already saved");
    expect(
      review.getByText("Nothing was saved now: the same records changed after you read them"),
    ).toBeDefined();
    expect(review.getByText(/It may have been your earlier attempt/)).toBeDefined();
    expect(review.queryByText(/somebody changed the same/)).toBeNull();
    const mine = within(review.getByRole("region", { name: "Your value of www A" }));
    const theirs = within(review.getByRole("region", { name: "Current value of www A" }));
    expect(mine.getByText(/TTL 120/)).toBeDefined();
    expect(theirs.getByText(/TTL 777/)).toBeDefined();
    expect((await stored("A"))?.ttl).toBe(777);
    await user.click(mine.getByRole("button", { name: "Use your value of www A" }));
    await user.click(review.getByRole("button", { name: "Save 1 change" }));
    await screen.findByText("1 change saved.");
    expect((await stored("A"))?.ttl).toBe(120);
  });

  it("does not delete again what somebody else made after an attempt without an answer", async () => {
    const { user, review } = await saveWithoutAnswer();
    await interfere("AAAA", 777);
    await user.click(review.getByRole("button", { name: "Save 2 changes" }));
    await review.findByText("One change needs a decision. Your values are kept.");
    expect((await stored("AAAA"))?.ttl).toBe(777);
  });

  /** Somebody else saves the same that is about to be saved, and not who saves it now. */
  const otherDoesTheSame = async (type: string, ttl: number) => {
    const set = await stored(type);
    if (set === undefined) throw new Error(`no ${type}`);
    const { name, version, records } = set;
    await api.saveBatch("example.net", [
      { op: "put", name: raw(name), type, version, ttl, records: records.map(raw) },
    ]);
  };
  const somebody = "Nothing was saved: somebody changed the same records";
  type User = Awaited<ReturnType<typeof renderAs>>["user"];
  /** Gives www A another TTL, which waits in the bar. */
  const changeTtl = async (user: User, ttl: string) => {
    await user.click(await button("Edit www A"));
    const form = await inDialog();
    await user.clear(form.getByLabelText("TTL"));
    await paste(user, form.getByLabelText("TTL"), ttl);
    await user.click(form.getByRole("button", { name: "Add to pending changes" }));
    await screen.findByRole("region", { name: "Pending changes" });
  };
  /** The same value was saved by somebody else: it was not this attempt. */
  const expectConflict = async () => {
    const review = await inDialog("Review pending changes");
    await review.findByText(somebody);
    expect(review.getByText("One change needs a decision. Your values are kept.")).toBeDefined();
    expect(review.queryByText(/already saved/)).toBeNull();
    return review;
  };

  it("does not say that a change that was never sent was already saved", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    await changeTtl(user, "120");
    await otherDoesTheSame("A", 120);
    await user.click(await button("Save changes"));
    await expectConflict();
  });

  it("forgets the attempt without an answer when the changes are discarded", async () => {
    const { user, review } = await saveWithoutAnswer();
    await user.click(review.getByRole("button", { name: "Close" }));
    await user.click(await button("Discard all"));
    await user.click(
      (await inDialog("Discard what was not saved?")).getByRole("button", { name: "Discard" }),
    );
    await screen.findByText("120");
    await changeTtl(user, "240");
    await user.click(await button("Review"));
    const again = await inDialog("Review pending changes");
    expect(again.queryByText(/may have been saved|still here/)).toBeNull();
    await otherDoesTheSame("A", 240);
    await user.click(again.getByRole("button", { name: "Save 1 change" }));
    await expectConflict();
  });

  it.each<[string, (user: User, review: Awaited<ReturnType<typeof inDialog>>) => Promise<void>]>([
    [
      "it turns out that it was saved",
      async (user, review) => {
        await user.click(review.getByRole("button", { name: "Save 2 changes" }));
        await screen.findByText("They were already saved.");
      },
    ],
    [
      "a later one works",
      async (user, review) => {
        // The conflict tells what is there, and then it is saved over it.
        await interfere("A", 777);
        await interfere("AAAA", 777);
        await user.click(review.getByRole("button", { name: "Save 2 changes" }));
        await user.click(await review.findByRole("button", { name: "Use your value of www A" }));
        await user.click(review.getByRole("button", { name: "Use your value of www AAAA" }));
        await user.click(review.getByRole("button", { name: "Save 2 changes" }));
        await screen.findByText("2 changes saved.");
      },
    ],
  ])("forgets the attempt without an answer when %s", async (_, settle) => {
    const { user, review } = await saveWithoutAnswer();
    await settle(user, review);
    await waitFor(() => {
      expect(screen.queryByRole("button", { name: "Edit www AAAA" })).toBeNull();
    });
    await changeTtl(user, "240");
    await otherDoesTheSame("A", 240);
    await user.click(await button("Save changes"));
    await expectConflict();
  });

  it("forgets the attempt without an answer when the server says what there is", async () => {
    const { user, review } = await saveWithoutAnswer();
    await interfere("A", 777);
    await user.click(review.getByRole("button", { name: "Save 2 changes" }));
    await user.click(await review.findByRole("button", { name: "Use your value of www A" }));
    // Now it is of somebody else, whatever became of the first attempt.
    await otherDoesTheSame("A", 120);
    await user.click(review.getByRole("button", { name: "Save 1 change" }));
    await expectConflict();
  });

  it("reads the list again after an attempt without an answer, and says what to do", async () => {
    const { review } = await saveWithoutAnswer();
    expect(review.getByText(/^Your changes are still here\. Save them again/)).toBeDefined();
    // The row of the set that was deleted, behind the review.
    await waitFor(() => {
      expect(screen.queryByRole("checkbox", { name: "Select www AAAA", hidden: true })).toBeNull();
    });
    expect(screen.getByText("2 pending changes")).toBeDefined();
  });

  it("does not say that the changes are still here when it is known that nothing was saved", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    await user.click(await button("Delete www AAAA"));
    scenario.set({ responses: "failing" });
    await user.click(await button("Save changes"));
    const review = await inDialog("Review pending changes");
    await review.findByText("Nothing was saved");
    expect(review.queryByText(/still here/)).toBeNull();
  });

  it("keeps pending what was added after an attempt without an answer", async () => {
    const { user, review } = await saveWithoutAnswer();
    await user.click(review.getByRole("button", { name: "Close" }));
    await user.clear(screen.getByLabelText("Name"));
    await user.click(await button("Delete docs CNAME"));
    await user.click(await button("Save changes"));
    const again = await inDialog("Review pending changes");
    await again.findByText("2 changes were already saved");
    expect(again.getByText("What is below was not saved yet.")).toBeDefined();
    expect(await stored("CNAME", "docs")).toBeDefined();
    await user.click(again.getByRole("button", { name: "Save 1 change" }));
    await screen.findByText("1 change saved.");
    expect(await stored("CNAME", "docs")).toBeUndefined();
  });

  it("remembers an attempt without an answer in the other sections, and when the next one fails", async () => {
    const { user, review } = await saveWithoutAnswer();
    await user.click(review.getByRole("button", { name: "Close" }));
    await user.click(screen.getByRole("link", { name: "History" }));
    await user.click(await screen.findByRole("link", { name: "Records (2 pending)" }));
    scenario.set({ responses: "failing" });
    await user.click(await button("Save changes"));
    const again = await inDialog("Review pending changes");
    await again.findByText(
      "Nothing was saved now, but the attempt before may have saved the changes",
    );
    expect(again.getByText(/^The server could not read its database\./)).toBeDefined();
    scenario.set({ responses: "normal" });
    await user.click(again.getByRole("button", { name: "Save 2 changes" }));
    await screen.findByText("They were already saved.");
  });

  it("finds what an earlier attempt saved also when the answer has only the first conflicts", async () => {
    const { user, review } = await saveWithoutAnswer();
    const { transport } = transportModule;
    const spy = vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      const response = await transport(path, init);
      if (response.status !== 412) return response;
      const body = (await response.json()) as { conflicts: unknown[] };
      expect(body.conflicts).toHaveLength(2);
      return Response.json({ ...body, conflicts: body.conflicts.slice(0, 1) }, response);
    });
    await user.click(review.getByRole("button", { name: "Save 2 changes" }));
    const again = await review.findByRole("button", { name: "Save 1 change" });
    spy.mockRestore();
    await user.click(again);
    await screen.findByText("The change was already saved.");
  });

  it("knows its own SOA record, where the server writes another serial", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?type=SOA");
    await user.click(await button("Edit @ SOA"));
    const form = await inDialog();
    await user.clear(form.getByLabelText("Refresh"));
    await paste(user, form.getByLabelText("Refresh"), "1234");
    await user.click(form.getByRole("button", { name: "Add to pending changes" }));
    const { transport } = transportModule;
    // A server that has already another serial, whatever the clock says.
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      const response = await transport(path, init);
      if (response.status !== 412) return response;
      const text = (await response.text()).replace(/(?<=hostmaster\S+ )\d+/, "4000000000");
      return new Response(text, { status: 412 });
    });
    scenario.set({ loseNext: true });
    await user.click(await button("Save changes"));
    const review = await inDialog("Review pending changes");
    await user.click(await review.findByRole("button", { name: "Save 1 change" }));
    await screen.findByText("The change was already saved.");
  });

  it("shows every reason of a refusal, also when two of them are the same", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    await user.click(await button("Delete www AAAA"));
    const complaints = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const { transport } = transportModule;
    const same = { field: null, detail: "The same reason." };
    const errors = [0, 0, null, null].map((index) => ({ ...same, index }));
    vi.spyOn(transportModule, "transport").mockImplementation((path, init) =>
      path.endsWith("/batches")
        ? Promise.resolve(
            Response.json({ title: "Invalid", code: "invalid_zone", errors }, { status: 422 }),
          )
        : transport(path, init),
    );
    await user.click(await button("Save changes"));
    const review = await inDialog("Review pending changes");
    expect(await review.findAllByText("The same reason.")).toHaveLength(4);
    expect(complaints).not.toHaveBeenCalled();
  });

  it("simulates a batch in review, showing problems beside each change and blocking save", async () => {
    const { user } = await renderAs("editor", "/zones/example.net");
    await user.click(await button("Add record set"));
    const form = await inDialog("New record set");
    await paste(user, form.getByLabelText("Name"), "docs");
    await paste(user, form.getByLabelText("IPv4 address"), "192.0.2.7");
    await user.click(form.getByRole("button", { name: "Add to pending changes" }));

    await user.click(await button("Review"));
    const review = await inDialog("Review pending changes");
    await review.findByText("The zone would not be valid with these changes");
    expect(review.getByText(/cannot have CNAME and A/)).toBeDefined();
    const save = review.getByRole<HTMLButtonElement>("button", { name: "Save 1 change" });
    expect(save.disabled).toBe(true);
    expect(await seriousViolations(screen.getByRole("dialog"))).toEqual([]);
  });

  it("shows dry-run warnings beside each change and allows saving", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    await user.click(await button("Delete www AAAA"));
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      const response = await transport(path, init);
      if (!path.endsWith("/batches?dry_run=true")) return response;
      const body = (await response.json()) as Record<string, unknown>;
      return Response.json({
        ...body,
        warnings: [
          { index: 0, field: null, name: "www", type: "AAAA", detail: "Item warning." },
          { index: null, field: null, name: null, type: null, detail: "Zone warning." },
        ],
      });
    });
    await user.click(await button("Review"));
    const review = await inDialog("Review pending changes");
    await review.findByText("Item warning.");
    expect(review.getByText("Zone warning.")).toBeDefined();
    expect(review.getByRole<HTMLButtonElement>("button", { name: "Save 1 change" }).disabled).toBe(
      false,
    );
  });

  it("shows conflicts found during batch dry-run and lets the user resolve them", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    await user.click(await button("Edit www A"));
    const form = await inDialog("Edit www A");
    await user.clear(form.getByLabelText("TTL"));
    await paste(user, form.getByLabelText("TTL"), "120");
    await user.click(form.getByRole("button", { name: "Add to pending changes" }));
    // Another person updates www A before review opens.
    const { items } = await api.rrsets("example.net", { search: "www", type: "A" }, null, signal);
    const current = items[0];
    if (current === undefined) throw new Error("no set");
    await api.saveBatch("example.net", [
      {
        op: "put",
        name: raw("www"),
        type: "A",
        version: current.version,
        ttl: 900,
        records: current.records.map(raw),
      },
    ]);
    await user.click(await button("Review"));
    const review = await inDialog("Review pending changes");
    await review.findByRole("button", { name: "Use your value of www A" });
    await user.click(review.getByRole("button", { name: "Use your value of www A" }));
    await user.click(review.getByRole("button", { name: "Save 1 change" }));
    await screen.findByText("1 change saved.");
  });

  it("handles 422 invalid_request and 503 errors during batch dry-run", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    await user.click(await button("Delete www AAAA"));
    const { transport } = transportModule;
    let mode: "invalid" | "unavailable" | "ok" = "invalid";
    vi.spyOn(transportModule, "transport").mockImplementation((path, init) => {
      if (!path.endsWith("/batches?dry_run=true")) return transport(path, init);
      if (mode === "invalid") {
        return Promise.resolve(
          Response.json(
            {
              type: "about:blank",
              title: "Unprocessable Entity",
              status: 422,
              code: "invalid_request",
              detail: "Invalid batch.",
              errors: [
                { index: 0, field: "name", name: "www", type: "AAAA", detail: "Not allowed here." },
              ],
            },
            { status: 422, headers: { "Content-Type": "application/problem+json" } },
          ),
        );
      }
      if (mode === "unavailable") {
        return Promise.resolve(
          Response.json(
            {
              type: "about:blank",
              title: "Service Unavailable",
              status: 503,
              code: "storage_unavailable",
              detail: "Database busy.",
            },
            { status: 503, headers: { "Content-Type": "application/problem+json" } },
          ),
        );
      }
      return transport(path, init);
    });
    await user.click(await button("Review"));
    const review = await inDialog("Review pending changes");
    await review.findByText("Not allowed here.");
    expect(review.getByRole<HTMLButtonElement>("button", { name: "Save 1 change" }).disabled).toBe(
      true,
    );
    await user.click(review.getByRole("button", { name: "Close" }));

    mode = "unavailable";
    await user.click(await button("Review"));
    const review2 = await inDialog("Review pending changes");
    await review2.findByText("Could not load the check");
    mode = "ok";
    await user.click(review2.getByRole("button", { name: "Try again" }));
    await waitFor(() => {
      expect(review2.queryByText("Could not load the check")).toBeNull();
    });
  });

  it("explains when a batch has more changes than the returned conflicts", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    await user.click(await button("Delete www AAAA"));
    await user.click(await button("Edit www A"));
    const form = await inDialog("Edit www A");
    await user.clear(form.getByLabelText("TTL"));
    await paste(user, form.getByLabelText("TTL"), "120");
    await user.click(form.getByRole("button", { name: "Add to pending changes" }));
    scenario.set({ conflictNext: true });
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      const response = await transport(path, init);
      if (response.status !== 412) return response;
      const body = (await response.json()) as { conflicts: unknown[] };
      return Response.json({ ...body, conflicts: body.conflicts.slice(0, 1) }, response);
    });
    await user.click(await button("Save changes"));
    const review = await inDialog("Review pending changes");
    await review.findByText(/If other changes in this batch also changed on the server/);
  });

  it("explains not_enough_memory on batch save as nothing saved", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    await user.click(await button("Delete www AAAA"));
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation((path, init) => {
      if (!path.endsWith("/batches")) return transport(path, init);
      return Promise.resolve(
        Response.json(
          {
            type: "about:blank",
            title: "Conflict",
            status: 409,
            code: "not_enough_memory",
            detail: "The signatures of the zone do not fit in the memory of this server.",
          },
          { status: 409, headers: { "Content-Type": "application/problem+json" } },
        ),
      );
    });
    await user.click(await button("Save changes"));
    const review = await inDialog("Review pending changes");
    await review.findByText("Nothing was saved");
    expect(
      review.getByText("The signatures of the zone do not fit in the memory of this server."),
    ).toBeDefined();
    expect(review.queryByText(/may have been saved/)).toBeNull();
  });

  it("keeps the changes when the zone would not be valid, and says which one is wrong", async () => {
    const { user } = await renderAs("editor", "/zones/example.net");
    await user.click(await button("Add record set"));
    const form = await inDialog();
    await paste(user, form.getByLabelText("Name"), "docs");
    await paste(user, form.getByLabelText("IPv4 address"), "192.0.2.7");
    await user.click(form.getByRole("button", { name: "Add to pending changes" }));
    await user.click(await button("Save changes"));
    const dialog = await inDialog("Review pending changes");
    expect(dialog.getByText("Nothing was saved")).toBeDefined();
    expect(dialog.getByText(/cannot have CNAME and A/)).toBeDefined();
    await user.click(dialog.getByRole("button", { name: "Undo the change to docs A" }));
    expect(dialog.getByText("There are no pending changes.")).toBeDefined();
  });

  it("edits the contact of the SOA record as an address", async () => {
    const { user } = await renderAs("editor", "/zones/example.net");
    await user.click(await button("Edit @ SOA"));
    let dialog = await inDialog("Edit @ SOA");
    let contact = dialog.getByLabelText("Contact");
    expect(contact.getAttribute("value")).toBe("hostmaster@example.net");
    await user.clear(contact);
    await paste(user, contact, "first last@example.net");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));
    expect(dialog.getByText(/can only have spaces or another "@" in quotes/)).toBeDefined();
    await user.clear(contact);
    await paste(user, contact, "first.last@example.net");
    const name = "first\\.last.example.net.";
    expect(dialog.getByText(`In the record: ${name}`)).toBeDefined();
    await user.click(dialog.getByLabelText("Edit as text"));
    const text = dialog.getByLabelText<HTMLTextAreaElement>("One record per line");
    expect(text.value).toContain(` ${name} `);
    await user.click(dialog.getByLabelText("Edit as text"));
    contact = dialog.getByLabelText("Contact");
    expect(contact.getAttribute("value")).toBe("first.last@example.net");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));
    await user.click(await button("Save changes"));
    expect(await screen.findByText("1 change saved.")).toBeDefined();

    await user.click(await button("Edit @ SOA"));
    dialog = await inDialog("Edit @ SOA");
    expect(dialog.getByLabelText("Contact").getAttribute("value")).toBe("first.last@example.net");
  });

  /**
   * A zone whose stored contact is this one, which the simulated server would not let in, and
   * the changes that the interface sends.
   */
  function storeContact(contact: string) {
    // As they go through the wire, every text is a string.
    const sent: Trusted<Change>[] = [];
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      if (init.method === "POST" && path.endsWith("/batches")) {
        sent.push(...(JSON.parse(init.body as string) as { changes: Trusted<Change>[] }).changes);
      }
      const response = await transport(path, init);
      if (!path.includes("/rrsets")) return response;
      const text = await response.text();
      const stored = JSON.stringify(` ${contact} `).slice(1, -1);
      return new Response(
        text.replaceAll(" hostmaster.example.net. ", () => stored),
        {
          status: response.status,
          headers: response.headers,
        },
      );
    });
    return sent;
  }

  it.each([
    ["Admin.Example.NET.", "Admin@Example.NET"],
    ["a.b\\.c.example.net.", "a.b\\.c.example.net."],
    ["x.-bad.example.", "x.-bad.example."],
  ])("changes the SOA record without touching its contact: %s", async (stored, shown) => {
    const sent = storeContact(stored);
    const { user } = await renderAs("editor", "/zones/example.net?type=SOA");
    await user.click(await button("Edit @ SOA"));
    const dialog = await inDialog("Edit @ SOA");
    const contact = dialog.getByLabelText<HTMLInputElement>("Contact");
    expect(contact.value).toBe(shown);
    if (shown.includes("@")) expect(dialog.getByText(`In the record: ${stored}`)).toBeDefined();
    await user.clear(dialog.getByLabelText("Refresh"));
    await paste(user, dialog.getByLabelText("Refresh"), "1234");
    // Also through the form of text and back.
    await user.click(dialog.getByLabelText("Edit as text"));
    await user.click(dialog.getByLabelText("Edit as text"));
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).toBeNull();
    });
    expect(
      screen.getByText((text) => text.includes(` ${stored} `) && text.includes(" 1234 ")),
    ).toBeDefined();
    await user.click(await button("Save changes"));
    await waitFor(() => {
      expect(sent).toHaveLength(1);
    });
    const [change] = sent;
    const [record = ""] = change?.op === "put" ? change.records : [];
    expect(record.split(" ")[1]).toBe(stored);
    expect(record).toContain(" 1234 ");
  });

  it("checks the contact again as soon as somebody changes it", async () => {
    storeContact("x.-bad.example.");
    const { user } = await renderAs("editor", "/zones/example.net?type=SOA");
    await user.click(await button("Edit @ SOA"));
    const dialog = await inDialog("Edit @ SOA");
    const contact = dialog.getByLabelText("Contact");
    await user.clear(contact);
    await paste(user, contact, "a\\@example.net.");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));
    expect(dialog.getByText(/Type the address itself/)).toBeDefined();
    await user.clear(contact);
    await paste(user, contact, Array(4).fill("x".repeat(60)).join("."));
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));
    expect(dialog.getByText("The contact has at most 253 bytes in a DNS name.")).toBeDefined();
    expect(contact.getAttribute("aria-invalid")).toBe("true");
  });

  it("says that nothing was saved also when the answer does not say which change it is", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    await user.click(await button("Delete www AAAA"));
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation((path, init) =>
      path.endsWith("/batches")
        ? Promise.resolve(
            new Response(
              JSON.stringify({
                title: "Changed",
                code: "version_conflict",
                detail: "It changed meanwhile.",
              }),
              { status: 412 },
            ),
          )
        : transport(path, init),
    );
    await user.click(await button("Save changes"));
    const dialog = await inDialog("Review pending changes");
    expect(await dialog.findByText("It changed meanwhile.")).toBeDefined();
    expect(dialog.getByText("Nothing was saved")).toBeDefined();
  });

  it("explains the fields that are wrong in the form", async () => {
    const { user } = await renderAs("editor", "/zones/example.net");
    await user.click(await button("Add record set"));
    const dialog = await inDialog();
    await user.type(dialog.getByLabelText("Name"), "www");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));
    expect(dialog.getByText(/www already has A records/)).toBeDefined();
    expect(dialog.getByText("IPv4 address is required.")).toBeDefined();
    await user.clear(dialog.getByLabelText("Name"));
    await paste(user, dialog.getByLabelText("Name"), "www.example.org.");
    await user.click(dialog.getByRole("button", { name: "Add another record" }));
    for (const input of dialog.getAllByLabelText("IPv4 address")) {
      await paste(user, input, "192.0.2.1");
    }
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));
    expect(dialog.getByText("This name is outside example.net.")).toBeDefined();
    await user.clear(dialog.getByLabelText("Name"));
    await user.type(dialog.getByLabelText("Name"), "new");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));
    expect(dialog.getByText("The same record appears twice.")).toBeDefined();
  });

  it("edits the records as text", async () => {
    const { user } = await renderAs("editor", "/zones/example.net");
    await user.click(await button("Edit @ MX"));
    const dialog = await inDialog();
    await user.click(dialog.getByLabelText("Edit as text"));
    const text = dialog.getByLabelText<HTMLTextAreaElement>("One record per line");
    expect(text.value).toBe("10 mx1.example.net.\n20 mx2.example.net.");
    await user.clear(text);
    await user.type(text, "10");
    await user.click(dialog.getByLabelText("Edit as text"));
    expect(dialog.getByText("Record 1: it is incomplete.")).toBeDefined();
    await user.type(text, " mx1{Enter}30 mx3.example.org.");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));
    expect(await screen.findByText("30 mx3.example.org.")).toBeDefined();
    expect(row("@ MX").getByText("10 mx1.example.net.")).toBeDefined();
  });

  it("changes several sets at once and undoes them", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=api");
    await user.click(await screen.findByRole("checkbox", { name: "Select api A" }));
    await user.click(screen.getByRole("checkbox", { name: "Select api AAAA" }));
    await user.click(await button("Change TTL"));
    const dialog = await inDialog();
    await user.clear(dialog.getByLabelText("New TTL of 2 record sets"));
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));
    expect(dialog.getByText(/The TTL is a number/)).toBeDefined();
    await user.type(dialog.getByLabelText("New TTL of 2 record sets"), "600");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));
    await screen.findByText("2 pending changes");
    await user.click(await button("Undo the change to api A"));
    await screen.findByText("1 pending change");
    await user.click(screen.getByRole("checkbox", { name: "Select api A" }));
    await user.click(await button("Delete"));
    await screen.findByText("2 pending changes");
    await user.click(await button("Discard all"));
    let question = await inDialog("Discard what was not saved?");
    expect(question.getByText("2 changes to example.net")).toBeDefined();
    await user.click(question.getByRole("button", { name: "Keep editing" }));
    expect(screen.getByText("2 pending changes")).toBeDefined();
    await user.click(await button("Discard all"));
    question = await inDialog("Discard what was not saved?");
    await user.click(question.getByRole("button", { name: "Discard" }));
    expect(screen.queryByText("2 pending changes")).toBeNull();
  });

  it("warns that deleting a set makes another active again", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=blog");
    await user.click(await button("Delete blog A"));
    expect(screen.getByText(/Active again after it: CNAME/)).toBeDefined();
    await user.click(await button("Review"));
    expect((await inDialog()).getByText(/makes another type at this name active/)).toBeDefined();
  });

  it("asks before leaving the zone with pending changes, but not between its sections", async () => {
    const { user, router } = await renderAs("editor", "/zones/example.net");
    await user.click(await button("Delete www AAAA"));
    await user.click(screen.getByRole("link", { name: "History" }));
    await screen.findByRole("link", { name: "Records (1 pending)" });
    await user.click(screen.getByRole("link", { name: "Sign out" }));
    let dialog = await inDialog("Discard what was not saved?");
    expect(dialog.getByText("1 change to example.net")).toBeDefined();
    await user.click(dialog.getByRole("button", { name: "Keep editing" }));
    expect(router.state.location.pathname).toBe("/zones/example.net/history");
    await user.click(screen.getByRole("link", { name: "Zones" }));
    dialog = await inDialog("Discard what was not saved?");
    await user.click(dialog.getByRole("button", { name: "Discard" }));
    await screen.findByRole("heading", { level: 1, name: "Zones" });
  });

  it("gives focus to the heading when the bar of the pending changes leaves", async () => {
    const { user } = await renderAs("editor", "/zones/example.net");
    await user.click(await button("Delete www AAAA"));
    await user.click(await button("Save changes"));
    await screen.findByText("1 change saved.");
    expect(document.activeElement).toBe(screen.getByRole("heading", { level: 1 }));
    // The row is there until the list is read again, and its button does not lose the focus.
    await waitFor(() => {
      expect(screen.queryByRole("checkbox", { name: "Select www AAAA" })).toBeNull();
    });
    expect(document.activeElement).toBe(screen.getByRole("heading", { level: 1 }));
  });

  it("gives focus to the list when the row that had it is deleted", async () => {
    const { user } = await renderAs("editor", "/zones/example.net/tsig-keys");
    await user.click(await button("Delete dhcp-updates"));
    await user.click((await inDialog()).getByRole("button", { name: "Delete key" }));
    await waitFor(() => {
      expect(screen.queryByText("dhcp-updates")).toBeNull();
    });
    await waitFor(() => {
      expect(document.activeElement).not.toBe(document.body);
    });
  });

  it("says when the zone does not exist or cannot be seen", async () => {
    await renderAs("viewer", "/zones/example.com");
    await screen.findByRole("heading", { level: 1, name: "Zone not found" });
  });

  it("edits, creates, and filters F8/F16 RFC types and TYPEnnn without crashing", async () => {
    const sent: Trusted<Change>[] = [];
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      if (init.method === "POST" && path.endsWith("/batches")) {
        sent.push(...(JSON.parse(init.body as string) as { changes: Trusted<Change>[] }).changes);
      }
      return transport(path, init);
    });

    const { user, router } = await renderAs("editor", "/zones/example.net");

    // 1. Create F8 (DNAME), F16 (DSYNC), and custom RFC 3597 (TYPE65280) record sets.
    await user.click(await button("Add record set"));
    let dialog = await inDialog("New record set");
    await paste(user, dialog.getByLabelText("Name"), "old");
    await user.selectOptions(dialog.getByLabelText("Type"), "DNAME");
    expect(dialog.queryByLabelText("Edit as text")).toBeNull();
    let textarea = dialog.getByLabelText<HTMLTextAreaElement>("One record per line");
    await paste(user, textarea, "new.example.org.");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));

    await user.click(await button("Add record set"));
    dialog = await inDialog("New record set");
    await paste(user, dialog.getByLabelText("Name"), "_dsync");
    await user.selectOptions(dialog.getByLabelText("Type"), "DSYNC");
    expect(dialog.queryByLabelText("Edit as text")).toBeNull();
    textarea = dialog.getByLabelText<HTMLTextAreaElement>("One record per line");
    await paste(user, textarea, "CDS NOTIFY 5359 scanner.example.net.");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));

    await user.click(await button("Add record set"));
    dialog = await inDialog("New record set");
    await paste(user, dialog.getByLabelText("Name"), "ext");
    await user.selectOptions(dialog.getByLabelText("Type"), "__custom__");
    await paste(user, dialog.getByLabelText("Custom type"), "type65280");
    expect(dialog.queryByLabelText("Edit as text")).toBeNull();
    textarea = dialog.getByLabelText<HTMLTextAreaElement>("One record per line");
    await paste(user, textarea, "\\# 4 01020304");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));

    await user.click(await button("Save changes"));
    await screen.findByText("3 changes saved.");

    // 2. Edit existing DNAME and TYPE65280 RRsets: RecordDialog opens in text mode without crashing.
    await user.click(await button("Edit old DNAME"));
    dialog = await inDialog("Edit old DNAME");
    expect(dialog.queryByLabelText("Edit as text")).toBeNull();
    textarea = dialog.getByLabelText<HTMLTextAreaElement>("One record per line");
    expect(textarea.value).toBe("new.example.org.");
    await user.clear(textarea);
    await paste(user, textarea, "newer.example.org.");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));

    await user.click(await button("Edit ext TYPE65280"));
    dialog = await inDialog("Edit ext TYPE65280");
    expect(dialog.queryByLabelText("Edit as text")).toBeNull();
    textarea = dialog.getByLabelText<HTMLTextAreaElement>("One record per line");
    expect(textarea.value).toBe("\\# 4 01020304");
    await user.clear(textarea);
    await paste(user, textarea, "\\# 4 deadbeef");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));

    await user.click(await button("Save changes"));
    await screen.findByText("2 changes saved.");
    expect(
      sent.map((c) => ({
        op: c.op,
        name: c.name,
        type: c.type,
        records: c.op === "put" ? c.records : [],
      })),
    ).toEqual([
      { op: "put", name: "old", type: "DNAME", records: ["new.example.org."] },
      {
        op: "put",
        name: "_dsync",
        type: "DSYNC",
        records: ["CDS NOTIFY 5359 scanner.example.net."],
      },
      { op: "put", name: "ext", type: "TYPE65280", records: ["\\# 4 01020304"] },
      { op: "put", name: "old", type: "DNAME", records: ["newer.example.org."] },
      { op: "put", name: "ext", type: "TYPE65280", records: ["\\# 4 deadbeef"] },
    ]);

    // 3. Filter by F8/F16 RFC type (DNAME) and by custom TYPEnnn (TYPE65280).
    await user.selectOptions(screen.getByLabelText("Type"), "DNAME");
    expect(router.state.location.search).toBe("?type=DNAME");
    await screen.findByText("newer.example.org.");
    await user.selectOptions(screen.getByLabelText("Type"), "__custom__");
    await paste(user, screen.getByLabelText("Custom type"), "notatype");
    await user.click(screen.getByRole("button", { name: "Apply type filter" }));
    expect(screen.getByText(/Enter a valid DNS record type/)).toBeDefined();
    expect(router.state.location.search).toBe("?type=DNAME");
    await user.clear(screen.getByLabelText("Custom type"));
    await paste(user, screen.getByLabelText("Custom type"), "type65280");
    await user.click(screen.getByRole("button", { name: "Apply type filter" }));
    expect(router.state.location.search).toBe("?type=TYPE65280");
    await screen.findByText("\\# 4 deadbeef");
  });

  it("canonicalizes TYPEnnn, preserves NAPTR quotes, edits from ReviewDialog, and validates named views", async () => {
    const sent: Trusted<Change>[] = [];
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      if (init.method === "POST" && path.endsWith("/batches")) {
        sent.push(...(JSON.parse(init.body as string) as { changes: Trusted<Change>[] }).changes);
      }
      return transport(path, init);
    });

    const { user } = await renderAs("editor", "/zones/example.net");

    // 1. Canonicalizing TYPE1 catches existing www A via isTaken instead of sending duplicate TYPE1.
    await user.click(await button("Add record set"));
    let dialog = await inDialog("New record set");
    await paste(user, dialog.getByLabelText("Name"), "www");
    await user.selectOptions(dialog.getByLabelText("Type"), "__custom__");
    await paste(user, dialog.getByLabelText("Custom type"), "TYPE1");
    await paste(user, dialog.getByLabelText("One record per line"), "192.0.2.99");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));
    expect(dialog.getByText(/www already has A records/)).toBeDefined();
    expect(await seriousViolations(screen.getByRole("dialog"))).toEqual([]);

    // 2. Canonicalizing TYPE39 -> DNAME enforces single-record rule and sends canonical type DNAME.
    await user.clear(dialog.getByLabelText("Name"));
    await paste(user, dialog.getByLabelText("Name"), "alias39");
    await user.clear(dialog.getByLabelText("Custom type"));
    await paste(user, dialog.getByLabelText("Custom type"), "type39");
    await user.clear(dialog.getByLabelText("One record per line"));
    await paste(
      user,
      dialog.getByLabelText("One record per line"),
      "a.example.org.\nb.example.org.",
    );
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));
    expect(dialog.getByText("DNAME allows only one record.")).toBeDefined();
    await user.clear(dialog.getByLabelText("One record per line"));
    await paste(user, dialog.getByLabelText("One record per line"), "a.example.org.");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));

    // 3. NAPTR quotes and spaces are preserved verbatim, and editing from ReviewDialog works without crash.
    const naptrText = '100 10 "u" "E2U+sip" "!^.*$!sip:info@example.com!" .';
    await user.click(await button("Add record set"));
    dialog = await inDialog("New record set");
    await paste(user, dialog.getByLabelText("Name"), "sip");
    await user.selectOptions(dialog.getByLabelText("Type"), "NAPTR");
    await paste(user, dialog.getByLabelText("One record per line"), naptrText);
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));

    // 4. TYPE16 -> TXT with RFC 3597 generic syntax `\# ...` is kept verbatim (not quoted).
    await user.click(await button("Add record set"));
    dialog = await inDialog("New record set");
    await paste(user, dialog.getByLabelText("Name"), "rawtxt");
    await user.selectOptions(dialog.getByLabelText("Type"), "__custom__");
    await paste(user, dialog.getByLabelText("Custom type"), "TYPE16");
    await paste(user, dialog.getByLabelText("One record per line"), "\\# 3 026869");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));

    // Open ReviewDialog and edit the pending NAPTR draft directly from ReviewDialog.
    await user.click(await button("Review"));
    let review = await inDialog("Review pending changes");
    await user.click(review.getByRole("button", { name: "Edit sip NAPTR" }));
    dialog = await inDialog("Edit sip NAPTR");
    const naptrArea = dialog.getByLabelText<HTMLTextAreaElement>("One record per line");
    expect(naptrArea.value).toBe(naptrText);
    const updatedNaptr = '200 10 "u" "E2U+sip" "!^.*$!sip:sales@example.com!" .';
    await user.clear(naptrArea);
    await paste(user, naptrArea, updatedNaptr);
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));

    review = await inDialog("Review pending changes");
    await user.click(review.getByRole("button", { name: "Save 3 changes" }));
    await screen.findByText("3 changes saved.");
    expect(
      sent.map((c) => ({
        op: c.op,
        name: c.name,
        type: c.type,
        records: c.op === "put" ? c.records : [],
      })),
    ).toEqual([
      { op: "put", name: "alias39", type: "DNAME", records: ["a.example.org."] },
      { op: "put", name: "sip", type: "NAPTR", records: [updatedNaptr] },
      { op: "put", name: "rawtxt", type: "TXT", records: ["\\# 3 026869"] },
    ]);

    // 4b. Re-editing saved rawtxt TXT (`\# ...`) opens in text mode, refuses switching to structured
    // fields while `\#` is present, and saves a normal edit without silently restoring `\#`.
    await user.click(await button("Edit rawtxt TXT"));
    dialog = await inDialog("Edit rawtxt TXT");
    const rawArea = dialog.getByLabelText<HTMLTextAreaElement>("One record per line");
    expect(rawArea.value).toBe("\\# 3 026869");
    await user.click(dialog.getByLabelText("Edit as text"));
    expect(dialog.getByText(/RFC 3597 \\# records can only be edited as text/)).toBeDefined();
    expect(rawArea.value).toBe("\\# 3 026869");
    await user.clear(rawArea);
    await paste(user, rawArea, '"hello world"');
    await user.click(dialog.getByLabelText("Edit as text"));
    expect(dialog.getByLabelText<HTMLTextAreaElement>("Text").value).toBe("hello world");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));
    await user.click(await button("Save changes"));
    await screen.findByText("1 change saved.");
    expect(sent.at(-1)).toMatchObject({
      op: "put",
      name: "rawtxt",
      type: "TXT",
      records: ['"hello world"'],
    });

    // 5. Named view: forbidden custom types report a single error (no duplicate), and invalid custom filter stays inline.
    await user.selectOptions(screen.getByLabelText("View"), "internal");
    await screen.findByText(/This view stores only overridden record sets/);

    await user.selectOptions(screen.getByLabelText("Type"), "__custom__");
    await paste(user, screen.getByLabelText("Custom type"), "FOOBAR");
    await user.click(screen.getByRole("button", { name: "Apply type filter" }));
    expect(screen.getByText(/Enter a valid DNS record type/)).toBeDefined();
    expect(screen.queryByText("View not found")).toBeNull();

    await user.click(await button("Add record set"));
    dialog = await inDialog("New record set");
    await paste(user, dialog.getByLabelText("Name"), "bad");
    await user.selectOptions(dialog.getByLabelText("Type"), "__custom__");
    await paste(user, dialog.getByLabelText("Custom type"), "TYPE46");
    await paste(user, dialog.getByLabelText("One record per line"), "\\# 2 0000");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));
    expect(dialog.getByText("One field needs your attention.")).toBeDefined();
    expect(dialog.getByText("RRSIG cannot be overridden in a view.")).toBeDefined();
  });
});

describe("DNSSEC", () => {
  it("shows the DS to copy and confirms it", async () => {
    const { user } = await renderAs("admin", "/zones/example.org/dnssec");
    const writeText = vi.spyOn(navigator.clipboard, "writeText");
    await user.click(await button("Copy digest"));
    const [[digest] = [""]] = writeText.mock.calls;
    expect(digest).toMatch(/^[0-9a-f]{64}$/);
    const { signal } = new AbortController();
    const [key] = (await api.dnssec("example.org", signal)).ds;
    await user.click(await button("Copy full record"));
    const record = `example.org. IN DS ${String(key?.key_tag)} 13 2 ${digest}`;
    expect(writeText).toHaveBeenLastCalledWith(record);
    expect(screen.getByText(record)).toBeDefined();
    await user.click(await button("Confirm the DS"));
    await user.click((await inDialog()).getByRole("button", { name: "The DS is published" }));
    expect(await screen.findByText("Signed, and the DS is confirmed")).toBeDefined();
    await user.click(await button("Change the proof of nonexistence"));
    expect((await inDialog()).getByLabelText<HTMLInputElement>("NSEC").checked).toBe(true);
    await user.click((await inDialog()).getByRole("button", { name: "Change" }));
    expect(await screen.findByText(/does not exist: NSEC\./)).toBeDefined();
  });

  it("guides a key change through the waits, showing both DS records at replace_ds", async () => {
    const { user } = await renderAs("admin", "/zones/example.com/dnssec");
    expect(await screen.findByText("Changing the key: step 2 of 5")).toBeDefined();
    expect(screen.queryByText(/New DS/)).toBeNull();
    await user.click(await button("Prototype controls"));
    await user.click(await button("End DNSSEC waiting periods"));
    expect(await screen.findByText("New DS: the one the registrar must have")).toBeDefined();
    expect(
      screen.getByText("Present DS: replace it with the new one at the registrar"),
    ).toBeDefined();
    await user.click(await button("Confirm the new DS"));
    const dialog = await inDialog();
    await user.selectOptions(dialog.getByLabelText("TTL of the DS in the parent zone"), "3600");
    await user.click(dialog.getByRole("button", { name: "The new DS is published" }));
    expect(await screen.findByText("Changing the key: step 4 of 5")).toBeDefined();
    expect(screen.queryByRole("button", { name: "Cancel the key change" })).toBeNull();
  });

  it("shows DNSSEC warnings on ip6.arpa, including in the enable dialog", async () => {
    const { user } = await renderAs("admin", "/zones/1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa/dnssec");
    expect(await screen.findByText(/NSEC3 takes many times the memory of NSEC/)).toBeDefined();
    await user.click(await button("Turn DNSSEC on"));
    const dialog = await inDialog("Turn DNSSEC on");
    expect(dialog.getByText(/NSEC3 takes many times the memory of NSEC/)).toBeDefined();
    expect(await seriousViolations(screen.getByRole("dialog"))).toEqual([]);
  });

  it("explains the wait before showing the DS in awaiting_ds (with and without wait_until)", async () => {
    const { transport } = transportModule;
    let until: string | null = "2026-12-13T12:00:00Z";
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      const response = await transport(path, init);
      if (!path.endsWith("/dnssec")) return response;
      const body = (await response.json()) as Record<string, unknown>;
      return Response.json({
        ...body,
        next_step: "wait_zone_ttl",
        wait_until: until,
        ds: [],
        allowed_actions: ["set-denial", "disable"],
      });
    });
    const first = await renderAs("admin", "/zones/example.org/dnssec");
    expect(await screen.findByText("Signed, waiting before showing the DS")).toBeDefined();
    expect(screen.getByText(/The DS will appear after/)).toBeDefined();
    expect(screen.queryByRole("button", { name: "Confirm the DS" })).toBeNull();
    first.unmount();

    until = null;
    await renderAs("admin", "/zones/example.org/dnssec");
    expect(
      await screen.findByText(
        "The zone is still being signed. The waiting period begins when that ends.",
      ),
    ).toBeDefined();
  });

  it("explains when a DNSSEC wait has not started yet (wait_until null)", async () => {
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      const response = await transport(path, init);
      if (!path.endsWith("/dnssec")) return response;
      const body = (await response.json()) as Record<string, unknown>;
      return Response.json({ ...body, wait_until: null });
    });
    await renderAs("admin", "/zones/example.com/dnssec");
    expect(
      await screen.findByText(
        "The zone is still being signed. The waiting period begins when that ends.",
      ),
    ).toBeDefined();
    expect(screen.queryByText(/Replace the DS at the registrar/)).toBeNull();
  });

  it("shows available_at (null or instant) on dnssec_waiting and not_enough_memory on refusal", async () => {
    const { user } = await renderAs("admin", "/zones/example.org/dnssec");
    const { transport } = transportModule;
    let body: Record<string, unknown> = {
      type: "about:blank",
      title: "Conflict",
      status: 409,
      code: "dnssec_waiting",
      detail: "Still signing.",
      available_at: null,
    };
    vi.spyOn(transportModule, "transport").mockImplementation((path, init) =>
      path.includes("/dnssec/")
        ? Promise.resolve(
            Response.json(body, {
              status: 409,
              headers: { "Content-Type": "application/problem+json" },
            }),
          )
        : transport(path, init),
    );
    await user.click(await button("Confirm the DS"));
    const dialog = await inDialog("Confirm the DS");
    await user.click(dialog.getByRole("button", { name: "The DS is published" }));
    await dialog.findByText("The waiting period has not started yet.");

    body = { ...body, detail: "Wait for resolvers.", available_at: "2026-12-13T12:00:00Z" };
    await user.click(dialog.getByRole("button", { name: "The DS is published" }));
    await dialog.findByText(/Available after/);
    expect(dialog.getByText(/UTC/)).toBeDefined();

    body = {
      type: "about:blank",
      title: "Conflict",
      status: 409,
      code: "not_enough_memory",
      detail: "Not enough memory to sign.",
    };
    await user.click(dialog.getByRole("button", { name: "The DS is published" }));
    await dialog.findByText("Not enough memory to sign.");
    expect(dialog.getByText("Could not change DNSSEC")).toBeDefined();
    expect(dialog.queryByText(/may have been done/)).toBeNull();
  });

  it("signs a zone, and explains a refusal", async () => {
    const { user } = await renderAs("admin", "/zones/shop.example.com/dnssec");
    await user.click(await button("Turn DNSSEC on"));
    const dialog = await inDialog();
    scenario.set({ responses: "failing" });
    await user.click(dialog.getByRole("button", { name: "Sign the zone" }));
    await dialog.findByText(/^The server could not read its database\./);
    scenario.set({ responses: "normal" });
    await user.click(dialog.getByRole("button", { name: "Sign the zone" }));
    expect(await screen.findByText("Signed, waiting for the DS at the registrar")).toBeDefined();
  });

  it("shows how turning it off works", async () => {
    const { user } = await renderAs("admin", "/zones/old.example.org/dnssec");
    await user.click(await button("Confirm that the DS was removed"));
    await user.click((await inDialog()).getByRole("button", { name: "The DS was removed" }));
    expect(await screen.findByText(/The signatures are removed after/)).toBeDefined();
  });

  it("offers no action to an editor", async () => {
    await renderAs("editor", "/zones/example.net/dnssec");
    await screen.findByText("Signed, and the DS is confirmed");
    expect(screen.queryByRole("button", { name: /^(Turn|Change|Confirm|Cancel)/ })).toBeNull();
  });

  const secretMissingProblem = () =>
    Response.json(
      {
        type: "about:blank",
        title: "Conflict",
        status: 409,
        code: "secret_missing",
        detail:
          "The private part of a key of the zone has not arrived from the other servers yet. Wait for it.",
      },
      { status: 409, headers: { "Content-Type": "application/problem+json" } },
    );

  it.each([
    [
      "confirm-ds (awaiting_ds)",
      "/zones/example.org/dnssec",
      "Confirm the DS",
      "The DS is published",
      "confirm-ds",
      "The private key is permanently lost in every server, and the DS is already updated at the registrar",
      { lost_private: true },
      "Signed, and the DS is confirmed",
    ],
    [
      "confirm-ds-removed (disabling)",
      "/zones/old.example.org/dnssec",
      "Confirm that the DS was removed",
      "The DS was removed",
      "confirm-ds-removed",
      "The private key is permanently lost in every server, and no DS remains at the registrar",
      { ds_ttl: 86400, lost_private: true },
      "The signatures are removed after",
    ],
  ] as const)(
    "offers explicit lost_private recovery when %s fails with secret_missing",
    async (_label, path, opener, submit, action, checkboxLabel, expectedBody, doneText) => {
      const { user } = await renderAs("admin", path);
      await button(opener);
      const { transport } = transportModule;
      const sent: Record<string, unknown>[] = [];
      vi.spyOn(transportModule, "transport").mockImplementation(async (url, init) => {
        if (url.endsWith(`/dnssec/${action}`) && init.method === "POST") {
          const body = JSON.parse(init.body as string) as Record<string, unknown>;
          sent.push(body);
          if (body.lost_private !== true) return secretMissingProblem();
        }
        return transport(url, init);
      });

      await user.click(await button(opener));
      const dialog = await inDialog(opener);
      expect(dialog.queryByText("Private key permanently lost?")).toBeNull();

      // First attempt without lost_private returns secret_missing and reveals explicit confirmation.
      await user.click(dialog.getByRole("button", { name: submit }));
      await dialog.findByText("Private key permanently lost?");
      expect(dialog.getByText(/private part of a key of the zone has not arrived/i)).toBeDefined();
      expect(await seriousViolations(screen.getByRole("dialog"))).toEqual([]);

      // Retrying without checking the confirmation still omits lost_private.
      await user.click(dialog.getByRole("button", { name: submit }));
      await waitFor(() => {
        expect(sent).toHaveLength(2);
      });
      expect(sent[1]?.lost_private).toBeUndefined();

      // Checking the confirmation switches the button to danger and sends lost_private: true.
      await user.click(dialog.getByLabelText(checkboxLabel));
      const proceed = dialog.getByRole("button", { name: "Proceed without the private key" });
      expect(proceed.classList.contains("button-danger")).toBe(true);
      await user.click(proceed);
      expect(await screen.findByText(doneText, { exact: false })).toBeDefined();
      expect(sent[2]).toEqual(expectedBody);
    },
  );

  it("resets lost_private recovery when closing the dialog, and never offers it on other actions", async () => {
    const { user } = await renderAs("admin", "/zones/example.org/dnssec");
    await button("Confirm the DS");
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation((url, init) => {
      if (init.method === "POST" && url.includes("/dnssec/")) {
        return Promise.resolve(secretMissingProblem());
      }
      return transport(url, init);
    });

    await user.click(await button("Confirm the DS"));
    let dialog = await inDialog("Confirm the DS");
    await user.click(dialog.getByRole("button", { name: "The DS is published" }));
    await dialog.findByText("Private key permanently lost?");
    await user.click(dialog.getByRole("button", { name: "Cancel" }));

    // Reopening starts clean without the recovery prompt.
    await user.click(await button("Confirm the DS"));
    dialog = await inDialog("Confirm the DS");
    expect(dialog.queryByText("Private key permanently lost?")).toBeNull();
    await user.click(dialog.getByRole("button", { name: "Cancel" }));

    // An action that does not accept lost_private (disable) never offers recovery on secret_missing.
    await user.click(await button("Turn DNSSEC off"));
    dialog = await inDialog("Turn DNSSEC off");
    await user.click(dialog.getByRole("button", { name: "Start turning off" }));
    await dialog.findByText(/private part of a key of the zone has not arrived/i);
    expect(dialog.queryByText("Private key permanently lost?")).toBeNull();
  });
});

describe("history", () => {
  it("compares with now and restores", async () => {
    const { user } = await renderAs("editor", "/zones/example.net/history");
    await user.click(
      (await screen.findAllByRole("button", { name: /^Show \d+ change/ }))[0] as Element,
    );
    await user.click(await button(/^Restore the previous value of www A/));
    let dialog = await inDialog("Restore a record set");
    await user.click(await dialog.findByRole("button", { name: "Restore 1 set" }));
    expect(await screen.findByText("Restored as a new change.")).toBeDefined();
    await user.click(
      (await screen.findAllByRole("button", { name: /^Compare with now/ }))[0] as Element,
    );
    dialog = await inDialog("Compare with now");
    expect(await dialog.findByText("192.0.2.11")).toBeDefined();
  });

  it("compares again when what would be restored is another thing", async () => {
    await api.login("editor", simulatedPassword);
    const { signal } = new AbortController();
    const zone = await api.zone("example.net", signal);
    const batch = (await api.history("example.net", "", null, signal)).items.at(-1);
    if (batch === undefined) throw new Error("no history");
    const targets: RestoreTarget[] = [
      { scope: "instant", batch: batch.id },
      { scope: "batch", batch: batch.id },
      { scope: "rrset", batch: batch.id, name: raw("www"), type: "A" },
      { scope: "rrset", batch: batch.id, name: raw("www"), type: "AAAA" },
      { scope: "rrset", batch: batch.id, name: raw("www"), type: "AAAA", value: "after" },
      { scope: "rrset", batch: batch.id, name: raw("w\u200bww"), type: "AAAA" },
      { scope: "rrset", batch: "other", name: raw("w\u200bww"), type: "AAAA" },
    ];
    const asked: unknown[] = [];
    vi.spyOn(transportModule, "transport").mockImplementation((path, init) => {
      if (path.endsWith("/restore?dry_run=true")) asked.push(JSON.parse(init.body as string));
      const plan = { batch: null, changes: [], problems: [], warnings: [], content_version: "1" };
      return Promise.resolve(Response.json(plan));
    });
    const session = { account: null, error: undefined, epoch: 0, expired: false };
    const actions = {
      refusals: 0,
      reauthenticatedUntil: null,
      isRecentlyReauthenticated: () => false,
      markReauthenticated: vi.fn(),
      clearReauthenticated: vi.fn(),
      setAccount: vi.fn(),
      update: vi.fn(),
      refresh: vi.fn(),
      retry: vi.fn(),
    };
    const close = vi.fn();
    const draw = (target: RestoreTarget) => (
      <SessionContext value={{ ...session, ...actions }}>
        <MemoryRouter>
          <Routes>
            <Route element={<Outlet context={{ zone, canEdit: true }} />}>
              <Route
                path="/"
                element={
                  <RestoreDialog target={target} batch={batch} onRestored={close} onClose={close} />
                }
              />
            </Route>
          </Routes>
        </MemoryRouter>
      </SessionContext>
    );
    const { rerender } = render(<></>);
    for (const target of targets) {
      rerender(draw(target));
      await waitFor(() => {
        expect(asked.at(-1)).toEqual(target);
      });
    }
    expect(asked).toHaveLength(targets.length);
  });

  it("does not offer to restore what makes the zone invalid, and says why", async () => {
    const { user } = await renderAs("editor", "/zones/example.net/history");
    const undo = await screen.findAllByRole("button", { name: /^Undo this batch/ });
    await user.click(undo.at(-1) as Element);
    const dialog = await inDialog("Undo a batch");
    await dialog.findByText("The zone would not be valid with these values");
    expect(dialog.getAllByText("A zone needs its SOA record.")).toHaveLength(1);
    const restore = dialog.getByRole<HTMLButtonElement>("button", { name: "Restore 2 sets" });
    expect(restore.disabled).toBe(true);
  });

  it("compares again when the zone changed after the comparison", async () => {
    const { user } = await renderAs("editor", "/zones/example.net/history");
    const [show] = await screen.findAllByRole("button", { name: /^Show \d+ change/ });
    await user.click(show as Element);
    await user.click(await button(/^Restore the previous value of www A/));
    const dialog = await inDialog("Restore a record set");
    const restore = await dialog.findByRole("button", { name: "Restore 1 set" });
    const { signal } = new AbortController();
    const { items } = await api.rrsets("example.net", { search: "www", type: "A" }, null, signal);
    const [set] = items;
    await api.saveBatch("example.net", [
      {
        op: "put",
        name: raw("www"),
        type: "A",
        version: set?.version ?? null,
        ttl: 77,
        records: [raw("192.0.2.77")],
      },
    ]);
    await user.click(restore);
    await dialog.findByText("Nothing was restored");
    await user.click(dialog.getByRole("button", { name: "Compare again" }));
    await dialog.findByText("192.0.2.77");
    expect(dialog.queryByText("Nothing was restored")).toBeNull();
    await user.click(dialog.getByRole("button", { name: "Restore 1 set" }));
    await screen.findByText("Restored as a new change.");
  });

  it("only shows to a reader, and marks what another server won", async () => {
    const { user } = await renderAs("viewer", "/zones/example.net/history");
    await user.type(await screen.findByLabelText("Changes to the name"), "api");
    await screen.findByText("3 in total.");
    expect(screen.getByText("Not applied")).toBeDefined();
    // The API asks for an editor, also to compare.
    expect(screen.queryByRole("button", { name: /Undo|Restore|Compare/ })).toBeNull();
  });

  it("shows server-origin history entries with an empty author cleanly", async () => {
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      const response = await transport(path, init);
      if (!path.includes("/history")) return response;
      const body = (await response.json()) as { items: Record<string, unknown>[] };
      return Response.json({
        ...body,
        items: [
          {
            id: "v999",
            time: "2026-12-13T10:00:00Z",
            author: "",
            origin: "server",
            server: "ns1",
            changes: [
              {
                item: "dnssec",
                action: "changed",
                name: null,
                type: null,
                before: null,
                after: null,
                applied: true,
              },
            ],
          },
        ],
      });
    });
    await renderAs("viewer", "/zones/example.net/history");
    expect(await screen.findByText("The server")).toBeDefined();
    expect(screen.getByText(/on ns1/)).toBeDefined();
    expect(screen.queryByText(/via the server itself/)).toBeNull();
  });

  it("shows warnings from the restoration dry run beside each change and at the top", async () => {
    const { user } = await renderAs("editor", "/zones/example.net/history");
    const [show] = await screen.findAllByRole("button", { name: /^Show \d+ change/ });
    await user.click(show as Element);
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      const response = await transport(path, init);
      if (!path.endsWith("/restore?dry_run=true")) return response;
      const body = (await response.json()) as Record<string, unknown>;
      return Response.json({
        ...body,
        problems: [
          { index: null, field: null, name: "@", type: "NS", detail: "A zone needs NS records." },
        ],
        warnings: [
          { index: 0, field: null, name: "www", type: "A", detail: "Changed again later." },
          {
            index: null,
            field: null,
            name: "alias",
            type: "CNAME",
            detail: "This set does not come back.",
          },
          { index: null, field: null, name: null, type: null, detail: "DNSSEC stays as it is." },
        ],
      });
    });
    await user.click(await button(/^Restore the previous value of www A/));
    const dialog = await inDialog("Restore a record set");
    await dialog.findByText("Changed again later.");
    expect(dialog.getByText("DNSSEC stays as it is.")).toBeDefined();
    const problemLine = dialog.getByText(/A zone needs NS records\./).closest("p");
    expect(problemLine?.textContent).toBe("@ NS: A zone needs NS records.");
    expect(problemLine?.querySelector("code")?.textContent).toBe("@ NS");
    const warningLine = dialog.getByText(/This set does not come back\./).closest("p");
    expect(warningLine?.textContent).toBe("alias CNAME: This set does not come back.");
    expect(warningLine?.querySelector("code")?.textContent).toBe("alias CNAME");
    expect(await seriousViolations(screen.getByRole("dialog"))).toEqual([]);
  });

  it("shows general warnings even when the restoration would make no changes", async () => {
    const { user } = await renderAs("editor", "/zones/example.net/history");
    const [show] = await screen.findAllByRole("button", { name: /^Show \d+ change/ });
    await user.click(show as Element);
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      const response = await transport(path, init);
      if (!path.endsWith("/restore?dry_run=true")) return response;
      return Response.json({
        batch: null,
        changes: [],
        problems: [],
        warnings: [
          {
            index: null,
            field: null,
            name: "alias",
            type: "CNAME",
            detail: "This set does not come back.",
          },
        ],
        content_version: "1",
      });
    });
    await user.click(await button(/^Restore the previous value of www A/));
    const dialog = await inDialog("Restore a record set");
    await dialog.findByText("Nothing: the zone already has these values.");
    const warningLine = dialog.getByText(/This set does not come back\./).closest("p");
    expect(warningLine?.textContent).toBe("alias CNAME: This set does not come back.");
    expect(dialog.getByRole<HTMLButtonElement>("button", { name: "Restore 0 sets" }).disabled).toBe(
      true,
    );
    expect(await seriousViolations(screen.getByRole("dialog"))).toEqual([]);
  });

  it("brings back the value that lost to another one", async () => {
    const { user } = await renderAs("editor", "/zones/example.net/history");
    await user.type(await screen.findByLabelText("Changes to the name"), "api");
    await screen.findByText("3 in total.");
    const { transport } = transportModule;
    const asked: unknown[] = [];
    vi.spyOn(transportModule, "transport").mockImplementation((path, init) => {
      if (path.includes("/restore")) asked.push(JSON.parse(init.body as string));
      return transport(path, init);
    });
    for (const show of screen.getAllByRole("button", { name: /^Show \d+ change/ })) {
      await user.click(show);
    }
    await user.click(await button(/^Restore the value of api .+ that was not applied on/));
    const dialog = await inDialog("Restore a record set");
    await dialog.findByText(/the value that was not applied on/);
    await waitFor(() => {
      expect(dialog.getAllByRole("listitem").length).toBeGreaterThan(0);
    });
    expect(asked).toMatchObject([{ scope: "rrset", name: "api", value: "after" }]);
  });
});

describe("what is read after an attempt without an answer", () => {
  const earlier = "An earlier attempt may have been done";

  it("tells what became of the query logging of the zone", async () => {
    const { user } = await renderAs("admin", "/zones/example.org/settings");
    scenario.set({ loseNext: true });
    await user.click(await button("Turn query logging on"));
    await screen.findByText("It may have been done");
    await user.click(await button("Read what is there now"));
    await button("Turn query logging off");
    expect(screen.queryByText("It may have been done")).toBeNull();
    // What is refused now is another change.
    scenario.set({ responses: "failing" });
    await user.click(await button("Turn query logging off"));
    await screen.findByText("Could not change query logging");
    expect(screen.queryByText(earlier)).toBeNull();
  });

  it("tells what became of a restoration", async () => {
    const { user } = await renderAs("editor", "/zones/example.net/history");
    const [show] = await screen.findAllByRole("button", { name: /^Show \d+ change/ });
    await user.click(show as Element);
    await user.click(await button(/^Restore the previous value of www A/));
    const dialog = await inDialog("Restore a record set");
    const restore = () => dialog.findByRole("button", { name: "Restore 1 set" });
    const { transport } = transportModule;
    const spy = vi.spyOn(transportModule, "transport").mockImplementation((path, init) => {
      const dry = path.endsWith("?dry_run=true");
      if (init.method === "GET" || dry) return transport(path, init);
      return Promise.reject(new TypeError("Failed to fetch"));
    });
    await user.click(await restore());
    await dialog.findByText("It may have been done");
    spy.mockRestore();
    await user.click(dialog.getByRole("button", { name: "Compare again" }));
    await waitFor(() => {
      expect(dialog.queryByText("It may have been done")).toBeNull();
    });
    scenario.set({ responses: "failing" });
    await user.click(await restore());
    await dialog.findByText("Nothing was restored");
    expect(dialog.queryByText(earlier)).toBeNull();
  });
});

describe("TSIG keys", () => {
  it("creates a key, shows the secret once and deletes it", async () => {
    const { user } = await renderAs("editor", "/zones/example.net/tsig-keys");
    await user.click(await button("New key"));
    const form = await inDialog();
    await user.click(form.getByRole("button", { name: "Create key" }));
    await form.findByText("Enter a name.");
    await paste(user, form.getByLabelText("Name"), "web2");
    await user.selectOptions(form.getByLabelText("Algorithm"), "hmac-sha512");
    await paste(user, form.getByLabelText("At or below the name"), "web2.example.net");
    await user.click(form.getByRole("button", { name: "Create key" }));
    const secret = await inDialog("Key web2.example.net created");
    expect(secret.getByRole("button", { name: "Copy secret" })).toBeDefined();
    await user.click(secret.getByRole("button", { name: "I have copied it" }));
    await waitFor(() => {
      expect(document.activeElement).toBe(screen.getByRole("button", { name: "New key" }));
    });
    await user.click(await button("Delete web2"));
    await user.click((await inDialog()).getByRole("button", { name: "Delete key" }));
    expect(await screen.findByText("Key web2 deleted.")).toBeDefined();
  });

  it("warns about stale _acme-challenge records older than 24 hours and links to filter them", async () => {
    const first = await renderAs("editor", "/zones/example.net");
    await screen.findByText("ACME challenges left behind");
    expect(screen.getByText(/One TXT record in/)).toBeDefined();
    expect(screen.getByText(/is older than 24 hours\. Delete it/)).toBeDefined();
    expect(await seriousViolations(first.container)).toEqual([]);
    await first.user.click(screen.getByRole("link", { name: "Show it" }));
    await waitFor(() => {
      expect(first.router.state.location.search).toBe("?name=_acme-challenge&type=TXT");
    });
    await first.user.click(screen.getByRole("link", { name: "TSIG keys" }));
    await screen.findByRole("heading", { level: 1, name: "example.net TSIG keys" });
    expect(screen.queryByText("ACME challenges left behind")).toBeNull();
    first.unmount();

    // Plural wording when more than one stale challenge exists.
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      const response = await transport(path, init);
      if (path !== "/api/v1/zones/example.net" || (init.method ?? "GET") !== "GET") return response;
      const body = (await response.json()) as Record<string, unknown>;
      return Response.json(
        {
          ...body,
          stale_challenges: ["_acme-challenge", "_acme-challenge.www"],
        },
        { status: response.status, headers: response.headers },
      );
    });
    await renderAs("editor", "/zones/example.net");
    await screen.findByText("ACME challenges left behind");
    expect(screen.getByText(/2 TXT records in/)).toBeDefined();
    expect(screen.getByText(/are older than 24 hours\. Delete them/)).toBeDefined();
    expect(screen.getByRole("link", { name: "Show them" }).getAttribute("href")).toBe(
      "/zones/example.net?name=_acme-challenge&type=TXT",
    );
  });

  it("does not instruct a viewer to delete stale _acme-challenge records while keeping the filter link", async () => {
    // Singular: mock data for example.net starts with one stale challenge.
    const singular = await renderAs("viewer", "/zones/example.net");
    await screen.findByText("ACME challenges left behind");
    expect(screen.getByText(/One TXT record in/)).toBeDefined();
    expect(
      screen.getByText(
        /is older than 24 hours\. Ask an editor to delete it if the client that created it has finished\./,
      ),
    ).toBeDefined();
    expect(screen.queryByText(/\. Delete it/)).toBeNull();
    expect(screen.getByRole("link", { name: "Show it" }).getAttribute("href")).toBe(
      "/zones/example.net?name=_acme-challenge&type=TXT",
    );
    expect(await seriousViolations(singular.container)).toEqual([]);
    singular.unmount();

    // Plural: two stale challenges as viewer.
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      const response = await transport(path, init);
      if (path !== "/api/v1/zones/example.net" || (init.method ?? "GET") !== "GET") return response;
      const body = (await response.json()) as Record<string, unknown>;
      return Response.json(
        {
          ...body,
          stale_challenges: ["_acme-challenge", "_acme-challenge.www"],
        },
        { status: response.status, headers: response.headers },
      );
    });
    await renderAs("viewer", "/zones/example.net");
    await screen.findByText("ACME challenges left behind");
    expect(screen.getByText(/2 TXT records in/)).toBeDefined();
    expect(
      screen.getByText(
        /are older than 24 hours\. Ask an editor to delete them if the clients that created them have finished\./,
      ),
    ).toBeDefined();
    expect(screen.queryByText(/\. Delete them/)).toBeNull();
    expect(screen.getByRole("link", { name: "Show them" }).getAttribute("href")).toBe(
      "/zones/example.net?name=_acme-challenge&type=TXT",
    );
  });

  it("creates a key with full options, handles 409/412 errors and reloads on conflict", async () => {
    vi.stubEnv("TZ", "Asia/Tokyo");
    const { user } = await renderAs("editor", "/zones/example.net/tsig-keys");
    await button("New key");
    const { transport } = transportModule;
    const createdPayloads: unknown[] = [];
    let failDeleteConflict = true;
    let reloads = 0;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      if (path === "/api/v1/zones/example.net/tsig-keys" && (init.method ?? "GET") === "GET") {
        reloads += 1;
        return transport(path, init);
      }
      if (path === "/api/v1/zones/example.net/tsig-keys" && init.method === "POST") {
        createdPayloads.push(JSON.parse(init.body as string));
        return transport(path, init);
      }
      if (
        failDeleteConflict &&
        init.method === "DELETE" &&
        path.startsWith("/api/v1/zones/example.net/tsig-keys/")
      ) {
        failDeleteConflict = false;
        const list = (await (
          await transport("/api/v1/zones/example.net/tsig-keys", { method: "GET" })
        ).json()) as { items: Record<string, unknown>[] };
        return Response.json(
          {
            type: "about:blank",
            title: "Precondition Failed",
            status: 412,
            code: "version_conflict",
            detail: "The key changed after it was read.",
            current: list.items[0],
          },
          { status: 412, headers: { "Content-Type": "application/problem+json" } },
        );
      }
      return transport(path, init);
    });

    await user.click(await button("New key"));
    const form = await inDialog("New TSIG key");
    await paste(user, form.getByLabelText("Name"), "full-zone");
    await user.selectOptions(form.getByLabelText("Algorithm"), "hmac-sha512");
    await user.click(form.getByLabelText("Only ACME challenges"));
    expect(form.queryByLabelText("At or below the name")).toBeNull();
    fireEvent.change(form.getByLabelText("Expires"), { target: { value: "2031-02-03" } });
    await user.click(form.getByRole("button", { name: "Create key" }));
    const secret = await inDialog("Key full-zone.example.net created");
    await user.click(secret.getByRole("button", { name: "I have copied it" }));
    expect(createdPayloads).toEqual([
      {
        name: "full-zone",
        algorithm: "hmac-sha512",
        acme_only: false,
        acme_name: null,
        expires_at: "2031-02-03T14:59:59.000Z",
      },
    ]);

    // 412 version_conflict on DELETE shows stale message and reloads the list on close.
    const reloadsBefore = reloads;
    await user.click(await button("Delete full-zone"));
    const confirm = await inDialog("Delete TSIG key");
    await user.click(confirm.getByRole("button", { name: "Delete key" }));
    await confirm.findByText("The key changed after it was read.");
    expect(confirm.getByText("Close this to see what is there now.")).toBeDefined();
    await user.click(confirm.getByRole("button", { name: "Cancel" }));
    await waitFor(() => {
      expect(reloads).toBeGreaterThan(reloadsBefore);
    });
  });

  it("does not offer New key when the keys list failed to load", async () => {
    const { transport } = transportModule;
    let fail = true;
    vi.spyOn(transportModule, "transport").mockImplementation((path, init) => {
      if (fail && path.endsWith("/tsig-keys")) {
        return Promise.resolve(
          Response.json(
            {
              type: "about:blank",
              title: "Not Found",
              status: 404,
              code: "route_not_found",
              detail: "The API has no such path.",
            },
            { status: 404, headers: { "Content-Type": "application/problem+json" } },
          ),
        );
      }
      return transport(path, init);
    });
    const { user, container } = await renderAs("editor", "/zones/example.net/tsig-keys");
    expect(await screen.findByText("Could not load keys")).toBeDefined();
    expect(screen.queryByRole("button", { name: "New key" })).toBeNull();
    expect(await seriousViolations(container)).toEqual([]);

    fail = false;
    await user.click(screen.getByRole("button", { name: "Try again" }));
    expect(await button("New key")).toBeDefined();
  });

  it("displays granular F11 rules on TSIG keys", async () => {
    await api.login("editor", simulatedPassword);
    await api.createTsigKey("example.net", {
      name: "ddns-key",
      algorithm: "hmac-sha256",
      acme_only: false,
      acme_name: null,
      rules: [{ pattern: "home.example.net", types: ["A", "AAAA"] }],
      expires_at: null,
    });
    const { container } = await renderAs("editor", "/zones/example.net/tsig-keys");
    const keyRow = within((await button("Delete ddns-key")).closest("tr") as HTMLElement);
    expect(keyRow.getByText(/Rules:/)).toBeDefined();
    expect(keyRow.getByText("home.example.net")).toBeDefined();
    expect(keyRow.getByText(/\(A, AAAA\)/)).toBeDefined();
    expect(await seriousViolations(container)).toEqual([]);
  });
});

describe("settings", () => {
  it("turns query logging on with a deadline or indefinitely, handles 412 conflict, and turns it off", async () => {
    const { user, container } = await renderAs("admin", "/zones/example.org/settings");
    await user.selectOptions(await screen.findByLabelText("For how long"), "72");
    await user.click(await button("Turn query logging on"));
    expect(await screen.findByText("The queries to this zone are being logged")).toBeDefined();
    expect(screen.getByText(/On for this zone, in every server, until/)).toBeDefined();
    expect(screen.getByRole("link", { name: "Change it" }).getAttribute("href")).toBe(
      "/zones/example.org/settings",
    );
    expect(await seriousViolations(container)).toEqual([]);

    // Another administrator changes query logging meanwhile -> 412 version_conflict -> Read what is there now.
    const { signal } = new AbortController();
    const current = await api.zone("example.org", signal);
    await api.setZoneQueryLog(current, { enabled: true, hours: null });
    await user.click(await button("Turn query logging off"));
    await screen.findByText("Could not change query logging");
    await user.click(await button("Read what is there now"));
    expect(
      await screen.findByText(/On for this zone, in every server, with no end set\./),
    ).toBeDefined();
    expect(screen.getByText(/has no end set\./)).toBeDefined();
    expect(screen.queryByRole("alert")).toBeNull();

    await user.click(await button("Turn query logging off"));
    await button("Turn query logging on");

    // Turn on indefinitely via the UI ("Until I turn it off").
    await user.selectOptions(await screen.findByLabelText("For how long"), "");
    await user.click(await button("Turn query logging on"));
    expect(
      await screen.findByText(/On for this zone, in every server, with no end set\./),
    ).toBeDefined();
    await user.click(await button("Turn query logging off"));
    await button("Turn query logging on");
  });

  it("deletes the zone only with its name typed, even with pending changes", async () => {
    const { user, router } = await renderAs("admin", "/zones/example.org?type=NS");
    await user.click(await screen.findByRole("checkbox", { name: "Select @ NS" }));
    await user.click(await button("Change TTL"));
    await user.clear((await inDialog()).getByRole("textbox"));
    await user.type((await inDialog()).getByRole("textbox"), "60{Enter}");
    await user.click(screen.getByRole("link", { name: "Settings" }));
    await user.click(await button("Delete zone…"));
    const dialog = await inDialog("Delete zone");
    await paste(user, dialog.getByRole("textbox"), "example.net");
    await user.click(dialog.getByRole("button", { name: "Delete zone" }));
    expect(dialog.getByText("Type example.org exactly to continue.")).toBeDefined();
    await user.clear(dialog.getByRole("textbox"));
    await paste(user, dialog.getByRole("textbox"), "example.org");
    await user.keyboard("{Enter}");
    await waitFor(() => {
      expect(router.state.location.pathname).toBe("/zones");
    });
    expect(await screen.findByText("Zone example.org deleted.")).toBeDefined();
  });

  it("manages F10/F11 zone status, routing, import, export, clone, and RRset metadata", async () => {
    const { user, container, router } = await renderAs("admin", "/zones/example.org/settings");
    expect(await seriousViolations(container)).toEqual([]);

    // 1. Toggle zone disabled status.
    await user.click(await button("Disable zone"));
    expect(await screen.findByText("Zone disabled from DNS answers.")).toBeDefined();
    expect(screen.getByText("Disabled")).toBeDefined();
    await user.click(await button("Enable zone"));
    expect(await screen.findByText("Zone enabled for DNS answers.")).toBeDefined();

    // 2. Save routing options (template zone).
    await paste(user, screen.getByLabelText("Template zone"), "example.net");
    await user.click(await button("Save routing options"));
    expect(await screen.findByText("Zone routing options saved.")).toBeDefined();

    // 3. Export zone as BIND.
    await user.click(await button("Export BIND zone file"));
    expect(await screen.findByText("Zone exported in BIND format.")).toBeDefined();
    const exported = screen.getByLabelText<HTMLTextAreaElement>("Exported BIND zone file");
    expect(exported.value).toContain("$ORIGIN example.org.");

    // 4. Dry-run import and real import with ; disabled comment:.
    const bindInput = "canary 300 IN A 192.0.2.88 ; disabled comment: rollout test\n";
    await paste(user, screen.getByLabelText("Zone file or JSON content"), bindInput);
    await user.click(await button("Validate import (dry run)"));
    expect(await screen.findByText("Validated 1 record set(s) (bind).")).toBeDefined();
    await user.click(await button("Import records"));
    expect(await screen.findByText("Imported 1 record set(s) (bind).")).toBeDefined();

    // 5. Navigate to Records tab and verify Disabled badge + Comment, then edit metadata in RecordDialog.
    await user.click(screen.getByRole("link", { name: "Records" }));
    await screen.findByText(/rollout test/);
    expect(screen.getByText("Disabled")).toBeDefined();
    await user.click(await button("Edit canary A"));
    const dialog = await inDialog("Edit canary A");
    await user.click(
      dialog.getByLabelText("Disable this record set (exclude from DNS, DNSSEC and AXFR)"),
    );
    await paste(user, dialog.getByLabelText("Weighted Round Robin weights"), "100");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));
    // Re-open the pending draft and change ONLY TTL: pending weights + disabled toggle MUST be preserved!
    await user.click(await button("Edit canary A"));
    const dialog2 = await inDialog("Edit canary A");
    await user.clear(dialog2.getByLabelText("TTL"));
    await paste(user, dialog2.getByLabelText("TTL"), "120");
    await user.click(dialog2.getByRole("button", { name: "Add to pending changes" }));
    expect(screen.getByText("Weights: 100")).toBeDefined();
    await user.click(await button("Save changes"));
    await screen.findByText("1 change saved.");
    expect(await screen.findByText("Weights: 100")).toBeDefined();

    // Clear comment and weights on canary A and verify setAfter removes them from UI state!
    await user.click(await button("Edit canary A"));
    const dialog3 = await inDialog("Edit canary A");
    await user.clear(dialog3.getByLabelText("Comment"));
    await user.clear(dialog3.getByLabelText("Weighted Round Robin weights"));
    await user.click(dialog3.getByRole("button", { name: "Add to pending changes" }));
    await user.click(await button("Save changes"));
    await screen.findByText("1 change saved.");
    expect(screen.queryByText(/rollout test/)).toBeNull();
    expect(screen.queryByText("Weights: 100")).toBeNull();

    // 6. Clone zone to a new zone name.
    await user.click(screen.getByRole("link", { name: "Settings" }));
    await paste(user, await screen.findByLabelText("Clone to new zone name"), "cloned.example.org");
    await user.click(await button("Clone zone"));
    await waitFor(() => {
      expect(router.state.location.pathname).toBe("/zones/cloned.example.org");
    });
  });

  it("handles 412 conflict diffs, form resync, blank custom report_channel validation, and import warnings", async () => {
    const { user } = await renderAs("admin", "/zones/example.org/settings");
    await screen.findByRole("heading", { name: /Zone status/ });

    // 1. Blank custom report_channel is rejected cleanly with inline field error.
    await user.selectOptions(screen.getByLabelText("DNS error reporting (RFC 9567)"), "custom");
    await paste(user, screen.getByLabelText("Report channel agent domain"), "   ");
    await user.click(await button("Save protocol options"));
    expect(screen.getByText("Enter a monitoring agent domain name.")).toBeDefined();

    // 2. Concurrent change triggers 412 conflict showing current vs submitted <dl className="facts">,
    // and clicking Read what is there now preserves touched values while showing current server values (D-04, D-01).
    const cur = await api.zone("example.org", new AbortController().signal);
    await api.setZoneOptions(cur, {
      confine_to_zone: true,
      report_channel: "agent.example.net",
    });
    await user.clear(screen.getByLabelText("Report channel agent domain"));
    await paste(user, screen.getByLabelText("Report channel agent domain"), "mine.example.net");
    await user.selectOptions(screen.getByLabelText("Confine answers to this zone"), "off");
    await user.click(await button("Save protocol options"));
    expect(await screen.findByText("Could not change DNS protocol options")).toBeDefined();
    expect(screen.getByText("Current confine-to-zone")).toBeDefined();
    expect(screen.getByText("Submitted confine-to-zone")).toBeDefined();
    expect(screen.getByText("agent.example.net")).toBeDefined();
    expect(screen.getByText("mine.example.net")).toBeDefined();

    await user.click(await button("Read what is there now"));
    await waitFor(() => {
      expect(screen.queryByText("Could not change DNS protocol options")).toBeNull();
    });
    expect(screen.getByLabelText<HTMLSelectElement>("Confine answers to this zone").value).toBe(
      "off",
    );
    expect(screen.getByLabelText<HTMLInputElement>("Report channel agent domain").value).toBe(
      "mine.example.net",
    );
    expect(screen.getByText("Current value on the server: On")).toBeDefined();
    expect(screen.getByText(/Current value on the server: agent\.example\.net/)).toBeDefined();
    // Saving again directly succeeds with the preserved values without retyping.
    await user.click(await button("Save protocol options"));
    expect(await screen.findByText("DNS protocol options saved.")).toBeDefined();

    // 2b. Unsaved routing edits survive sibling actions (Disable zone) and trigger useUnsaved guard (D-04).
    await paste(user, screen.getByLabelText("Template zone"), "example.net");
    await user.click(screen.getByRole("link", { name: "Zones" }));
    const discard = await inDialog("Discard what was not saved?");
    expect(discard.getByText("Settings for example.org")).toBeDefined();
    await user.click(discard.getByRole("button", { name: "Keep editing" }));
    await user.click(await button("Disable zone"));
    expect(await screen.findByText("Zone disabled from DNS answers.")).toBeDefined();
    expect(screen.getByLabelText<HTMLInputElement>("Template zone").value).toBe("example.net");
    await user.click(await button("Save routing options"));
    expect(await screen.findByText("Zone routing options saved.")).toBeDefined();

    // 3. Import warnings (line, name, UTF-8 type via <Data>, message) are rendered after import (D-02).
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation((path, init) => {
      if (path.startsWith("/api/v1/zones/example.org/import") && init.method === "POST") {
        return Promise.resolve(
          Response.json({
            format: "bind",
            imported: 1,
            skipped: 1,
            dry_run: true,
            warnings: [
              {
                line: 4,
                name: "bad.example.org",
                type: "TIPO-Ç",
                message: "Skipped unsupported directive.",
              },
            ],
          }),
        );
      }
      return transport(path, init);
    });
    await paste(
      user,
      screen.getByLabelText("Zone file or JSON content"),
      "ok 300 IN A 192.0.2.5\n",
    );
    await user.click(await button("Validate import (dry run)"));
    expect(await screen.findByText("1 import warning")).toBeDefined();
    expect(screen.getByText(/Line 4:/)).toBeDefined();
    expect(screen.getByText("bad.example.org")).toBeDefined();
    expect(screen.getByText("TIPO-Ç")).toBeDefined();
    expect(screen.getByText(/Skipped unsupported directive\./)).toBeDefined();
  });

  it("validates strict UTC expires_at, renders <Time> on RecordsPage, and shows F10/F11 metadata in ReviewDialog and 412 conflicts", async () => {
    vi.stubEnv("TZ", "Asia/Tokyo");
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    await user.click(await button("Edit www A"));
    let dialog = await inDialog("Edit www A");

    // D-09: Reject non-Z offset, > 40 chars, and 0001-01-01T00:00:00Z.
    const expInput = dialog.getByLabelText<HTMLInputElement>("Expires at (UTC)");
    for (const bad of [
      "2027-01-01T00:00:00+02:00",
      `2027-01-01T00:00:00.${"0".repeat(25)}Z`,
      "0001-01-01T00:00:00Z",
    ]) {
      await user.clear(expInput);
      await paste(user, expInput, bad);
      await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));
      expect(
        dialog.getByText("Must be an RFC 3339 UTC timestamp, e.g. 2027-01-01T00:00:00Z."),
      ).toBeDefined();
    }

    // Valid UTC timestamp + comment + disabled + weights + sync_ptr.
    await user.clear(expInput);
    await paste(user, expInput, "2027-01-01T00:00:00Z");
    await paste(user, dialog.getByLabelText("Comment"), "planned rollout");
    await user.click(
      dialog.getByLabelText("Disable this record set (exclude from DNS, DNSSEC and AXFR)"),
    );
    await paste(user, dialog.getByLabelText("Weighted Round Robin weights"), "70, 30");
    await user.click(
      dialog.getByLabelText("Synchronize matching PTR records in hosted reverse zones"),
    );
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));

    // D-10: RecordsPage renders expires_at via <Time> (UTC beside browser time zone).
    const wwwRow = row("www A");
    const timeEl = wwwRow.getByText(/2027-01-01 09:00:00/).closest("time");
    expect(timeEl?.getAttribute("datetime")).toBe("2027-01-01T00:00:00Z");
    expect(timeEl?.textContent).toContain("UTC");

    // D-10: ReviewDialog shows F10/F11 metadata changes.
    await user.click(await button("Review"));
    let review = await inDialog("Review pending changes");
    expect(review.getByText("Disabled: off → on")).toBeDefined();
    expect(review.getByText(/Comment:.*planned rollout/)).toBeDefined();
    expect(review.getByText(/Expires at:/)).toBeDefined();
    expect(review.getByText("Weights: 70, 30")).toBeDefined();
    expect(review.getByText("Sync PTR: on")).toBeDefined();
    expect(await seriousViolations(screen.getByRole("dialog"))).toEqual([]);
    await user.click(review.getByRole("button", { name: "Close" }));

    // Simulate concurrent metadata update by another operator -> 412 conflict shows metadata on BOTH sides
    // in ReviewDialog and in RecordDialog's ConflictNotice.
    const { items } = await api.rrsets(
      "example.net",
      { search: "www", type: "A" },
      null,
      new AbortController().signal,
    );
    const current = items[0];
    if (current === undefined) throw new Error("missing www A");
    await api.saveBatch("example.net", [
      {
        op: "put",
        name: raw("www"),
        type: "A",
        version: current.version,
        ttl: 900,
        records: current.records.map(raw),
        comment: "server side note",
        expires_at: "2028-06-01T12:00:00Z",
        weights: [50, 50],
      },
    ]);

    await user.click(await button("Save changes"));
    review = await inDialog("Review pending changes");
    const mine = within(review.getByRole("region", { name: "Your value of www A" }));
    const theirs = within(review.getByRole("region", { name: "Current value of www A" }));
    expect(mine.getByText(/planned rollout/)).toBeDefined();
    expect(mine.getByText("Weights: 70, 30")).toBeDefined();
    expect(mine.getByText("Sync PTR: on")).toBeDefined();
    expect(theirs.getByText(/server side note/)).toBeDefined();
    expect(theirs.getByText("Weights: 50, 50")).toBeDefined();
    expect(theirs.getByText(/2028-06-01/)).toBeDefined();

    // ConflictNotice inside RecordDialog also renders the server's current metadata.
    await user.click(mine.getByRole("button", { name: "Edit your value of www A" }));
    dialog = await inDialog("Edit www A");
    expect(dialog.getByText(/server side note/)).toBeDefined();
    expect(dialog.getByText("Weights: 50, 50")).toBeDefined();
    expect(dialog.getByText(/2028-06-01/)).toBeDefined();
    await user.click(dialog.getByRole("button", { name: "Cancel" }));
  });

  it("renders Auto-PTR 412 conflict suffixes through <Data> and preserves Auto-PTR edits on read", async () => {
    const { user, container } = await renderAs("admin", "/zones/2.0.192.in-addr.arpa/settings");
    await user.click(await screen.findByLabelText("Enable dynamic Auto-PTR synthesis"));
    await paste(user, screen.getByLabelText("Auto-PTR suffix domain"), "mine\u200b.example.net");

    const cur = await api.zone("2.0.192.in-addr.arpa", new AbortController().signal);
    await api.setZoneOptions(cur, {
      auto_ptr: { enabled: true, suffix: "theirs\u200b.example.net", ttl: 600 },
    });

    await user.click(await button("Save routing options"));
    expect(await screen.findByText("Could not change routing options")).toBeDefined();
    expect(screen.getByText("Current Auto-PTR")).toBeDefined();
    expect(screen.getByText("Submitted Auto-PTR")).toBeDefined();
    // Both current and submitted Auto-PTR suffixes pass through <Data>, marking U+200B visibly.
    expect(
      container.querySelectorAll('span.mark[data-mark="U+200B"]').length,
    ).toBeGreaterThanOrEqual(2);

    await user.click(await button("Read what is there now"));
    await waitFor(() => {
      expect(screen.queryByText("Could not change routing options")).toBeNull();
    });
    expect(screen.getByLabelText<HTMLInputElement>("Auto-PTR suffix domain").value).toBe(
      "mine\u200b.example.net",
    );
  });

  it("validates Auto-PTR TTL inline and displays prefix/separator through <Data> on 412 conflicts (D2-03)", async () => {
    const sentOptions: unknown[] = [];
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      if (init.method === "PUT" && path.endsWith("/options")) {
        sentOptions.push(JSON.parse(init.body as string));
      }
      return transport(path, init);
    });

    const { user, container } = await renderAs("admin", "/zones/2.0.192.in-addr.arpa/settings");
    await user.click(await screen.findByLabelText("Enable dynamic Auto-PTR synthesis"));
    await paste(user, screen.getByLabelText("Auto-PTR suffix domain"), "isp.example.net");

    const ttlInput = screen.getByLabelText<HTMLInputElement>("Auto-PTR TTL");
    for (const bad of ["abc", "600s", "0", "-5", "2147483648"]) {
      await user.clear(ttlInput);
      await paste(user, ttlInput, bad);
      await user.click(await button("Save routing options"));
      expect(
        screen.getByText("Auto-PTR TTL must be a whole number from 1 to 2147483647."),
      ).toBeDefined();
      expect(ttlInput.getAttribute("aria-invalid")).toBe("true");
    }
    expect(sentOptions).toHaveLength(0);

    // Blank TTL falls back to default 3600 without error.
    await user.clear(ttlInput);
    await user.click(await button("Save routing options"));
    expect(await screen.findByText("Zone routing options saved.")).toBeDefined();
    expect(sentOptions.at(-1)).toMatchObject({
      auto_ptr: { enabled: true, suffix: "isp.example.net", ttl: 3600 },
    });

    // Valid integer TTL is sent verbatim.
    await user.clear(ttlInput);
    await paste(user, ttlInput, "600");
    await paste(user, screen.getByLabelText("Auto-PTR prefix"), "mine\u200b-");
    await user.clear(screen.getByLabelText("Auto-PTR separator"));
    await paste(user, screen.getByLabelText("Auto-PTR separator"), ".\u200b");

    // Concurrent change altering only prefix and separator triggers 412 showing both through <Data>.
    const cur = await api.zone("2.0.192.in-addr.arpa", new AbortController().signal);
    await api.setZoneOptions(cur, {
      auto_ptr: {
        enabled: true,
        suffix: "isp.example.net",
        prefix: "srv\u200b-",
        separator: "_\u200b",
        ttl: 3600,
      },
    });

    await user.click(await button("Save routing options"));
    expect(await screen.findByText("Could not change routing options")).toBeDefined();
    const facts = screen.getByText("Current Auto-PTR").closest("dl") as HTMLElement;
    expect(facts.textContent).toContain("prefix srv");
    expect(facts.textContent).toContain("separator _");
    expect(facts.textContent).toContain("prefix mine");
    expect(facts.textContent).toContain("separator .");
    expect(facts.querySelectorAll('span.mark[data-mark="U+200B"]').length).toBeGreaterThanOrEqual(
      4,
    );

    // Reading current state shows current prefix and separator in the disputed field hint too.
    await user.click(await button("Read what is there now"));
    await waitFor(() => {
      expect(screen.queryByText("Could not change routing options")).toBeNull();
    });
    expect(screen.getByText(/Current value on the server:/).textContent).toContain("prefix srv");
    expect(screen.getByText(/Current value on the server:/).textContent).toContain("separator _");
    expect(await seriousViolations(container)).toEqual([]);

    // Save now succeeds with TTL 600.
    await user.click(await button("Save routing options"));
    expect(await screen.findByText("Zone routing options saved.")).toBeDefined();
    expect(sentOptions.at(-1)).toMatchObject({
      auto_ptr: {
        enabled: true,
        suffix: "isp.example.net",
        prefix: "mine\u200b-",
        separator: ".\u200b",
        ttl: 600,
      },
    });

    // Invalid TTL followed by disabling Auto-PTR clears error and saves auto_ptr: null.
    await user.clear(ttlInput);
    await paste(user, ttlInput, "bad-ttl");
    await user.click(await button("Save routing options"));
    expect(
      screen.getByText("Auto-PTR TTL must be a whole number from 1 to 2147483647."),
    ).toBeDefined();
    await user.click(screen.getByLabelText("Enable dynamic Auto-PTR synthesis"));
    await user.click(await button("Save routing options"));
    expect(await screen.findByText("Zone routing options saved.")).toBeDefined();
    expect(sentOptions.at(-1)).toMatchObject({ auto_ptr: null });
  });

  it("supports BIND generate_mode (dynamic vs expand) and Auto-PTR on DNSSEC-signed reverse zones (F21)", async () => {
    const { user, container } = await renderAs("admin", "/zones/2.0.192.in-addr.arpa/dnssec");
    await user.click(await button("Turn DNSSEC on"));
    const signDlg = await inDialog("Turn DNSSEC on");
    await user.click(signDlg.getByRole("button", { name: "Sign the zone" }));
    expect(
      await screen.findByText("Dynamic synthesis with on-the-fly DNSSEC (RFC 4470)"),
    ).toBeDefined();
    expect(await seriousViolations(container)).toEqual([]);

    await user.click(screen.getByRole("link", { name: "Settings" }));
    expect(
      await screen.findByText(/Auto-PTR answers are signed on the fly with RFC 4470/),
    ).toBeDefined();
    await user.click(await screen.findByLabelText("Enable dynamic Auto-PTR synthesis"));
    await paste(user, screen.getByLabelText("Auto-PTR suffix domain"), "signed.example.net");
    await user.click(await button("Save routing options"));
    expect(await screen.findByText("Zone routing options saved.")).toBeDefined();

    // Import BIND $GENERATE in dynamic mode, then expand mode.
    const modeSelect = screen.getByLabelText("Generate directive handling");
    expect((modeSelect as HTMLSelectElement).value).toBe("dynamic");
    await paste(
      user,
      screen.getByLabelText("Zone file or JSON content"),
      "$GENERATE 200-202 $ 3600 IN PTR dyn-$.example.net.\n",
    );
    await user.click(await button("Validate import (dry run)"));
    expect(
      await screen.findByText("Dry run: 0 record set(s), 1 $GENERATE rule(s), 0 skipped (bind)."),
    ).toBeDefined();

    await user.selectOptions(modeSelect, "expand");
    await user.click(await button("Validate import (dry run)"));
    expect(await screen.findByText("Dry run: 3 record set(s), 0 skipped (bind).")).toBeDefined();
    expect(await seriousViolations(container)).toEqual([]);
  });

  it("includes weights in batch PUT when A/AAAA records change IP or reorder with identical weights (D2-01)", async () => {
    const sent: Trusted<Change>[] = [];
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      if (init.method === "POST" && path.endsWith("/batches")) {
        sent.push(...(JSON.parse(init.body as string) as { changes: Trusted<Change>[] }).changes);
      }
      return transport(path, init);
    });

    const { user } = await renderAs("editor", "/zones/example.net?name=wrr");
    await screen.findByRole("button", { name: "Add record set" });

    // Create wrr A with ["192.0.2.1", "192.0.2.2"] and weights [90, 10].
    await user.click(await button("Add record set"));
    let dialog = await inDialog("New record set");
    await paste(user, dialog.getByLabelText("Name"), "wrr");
    await paste(user, dialog.getByLabelText("IPv4 address"), "192.0.2.1");
    await user.click(dialog.getByRole("button", { name: "Add another record" }));
    let [firstIp, secondIp] = dialog.getAllByLabelText("IPv4 address");
    if (!firstIp || !secondIp) throw new Error("missing IPv4 fields");
    await paste(user, secondIp, "192.0.2.2");
    await paste(user, dialog.getByLabelText("Weighted Round Robin weights"), "90, 10");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));
    await user.click(await button("Save changes"));
    await screen.findByText("1 change saved.");
    expect(sent.at(-1)).toMatchObject({
      op: "put",
      name: "wrr",
      type: "A",
      records: ["192.0.2.1", "192.0.2.2"],
      weights: [90, 10],
    });

    // (a) Replace first IP 192.0.2.1 -> 192.0.2.9 while keeping weights "90, 10":
    // payload MUST still include weights: [90, 10] so the backend runs AlignWeights,
    // and canonical sorting + setAfter realign stored/shown weights to [10, 90].
    await user.click(await button("Edit wrr A"));
    dialog = await inDialog("Edit wrr A");
    [firstIp, secondIp] = dialog.getAllByLabelText("IPv4 address");
    if (!firstIp || !secondIp) throw new Error("missing IPv4 fields");
    await user.clear(firstIp);
    await paste(user, firstIp, "192.0.2.9");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));
    await user.click(await button("Save changes"));
    await screen.findByText("1 change saved.");
    expect(sent.at(-1)).toMatchObject({
      op: "put",
      name: "wrr",
      type: "A",
      records: ["192.0.2.9", "192.0.2.2"],
      weights: [90, 10],
    });
    expect(await screen.findByText("Weights: 10, 90")).toBeDefined();

    // (b) Reorder canonical ["192.0.2.2", "192.0.2.9"] -> ["192.0.2.9", "192.0.2.2"] while keeping "10, 90":
    // payload MUST still include weights: [10, 90], and after save weights realign to [90, 10].
    await user.click(await button("Edit wrr A"));
    dialog = await inDialog("Edit wrr A");
    [firstIp, secondIp] = dialog.getAllByLabelText("IPv4 address");
    if (!firstIp || !secondIp) throw new Error("missing IPv4 fields");
    await user.clear(firstIp);
    await paste(user, firstIp, "192.0.2.9");
    await user.clear(secondIp);
    await paste(user, secondIp, "192.0.2.2");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));
    await user.click(await button("Save changes"));
    await screen.findByText("1 change saved.");
    expect(sent.at(-1)).toMatchObject({
      op: "put",
      name: "wrr",
      type: "A",
      records: ["192.0.2.9", "192.0.2.2"],
      weights: [10, 90],
    });
    expect(await screen.findByText("Weights: 90, 10")).toBeDefined();
  });

  it("shows realigned weights immediately after save and preserves opposite concurrent edits during save (D3-01)", async () => {
    const { transport } = transportModule;
    let holdList = false;
    const listReleases: (() => void)[] = [];
    let holdBatch = false;
    const batchReleases: (() => void)[] = [];
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      if (holdList && path.includes("/rrsets") && (init.method ?? "GET") === "GET") {
        await new Promise<void>((resolve) => {
          listReleases.push(resolve);
        });
      }
      const response = await transport(path, init);
      if (holdBatch && path.endsWith("/batches") && init.method === "POST") {
        await new Promise<void>((resolve) => {
          batchReleases.push(resolve);
        });
      }
      return response;
    });
    const releaseAll = (list: (() => void)[]) => {
      while (list.length > 0) list.shift()?.();
    };

    const { user } = await renderAs("editor", "/zones/example.net?name=wrr");
    await screen.findByRole("button", { name: "Add record set" });

    // 1. IPv4: save ["192.0.2.9", "192.0.2.2"] with [90, 10] while list reload is held.
    // setAfter must align optimistic/post-save weights to [10, 90] matching canonical ["192.0.2.2", "192.0.2.9"].
    await user.click(await button("Add record set"));
    let dialog = await inDialog("New record set");
    await paste(user, dialog.getByLabelText("Name"), "wrr4");
    await paste(user, dialog.getByLabelText("IPv4 address"), "192.0.2.9");
    await user.click(dialog.getByRole("button", { name: "Add another record" }));
    let [, secondField] = dialog.getAllByLabelText("IPv4 address");
    if (!secondField) throw new Error("missing IPv4 field");
    await paste(user, secondField, "192.0.2.2");
    await paste(user, dialog.getByLabelText("Weighted Round Robin weights"), "90, 10");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));

    holdList = true;
    await user.click(await button("Save changes"));
    await screen.findByText("1 change saved.");
    expect(row("wrr4 A").getByText("Weights: 10, 90")).toBeDefined();
    holdList = false;
    releaseAll(listReleases);

    // 2. IPv6: save ["2001:db8::2", "2001:0db8::1"] with [80, 20] while list reload is held.
    await user.click(await button("Add record set"));
    dialog = await inDialog("New record set");
    await paste(user, dialog.getByLabelText("Name"), "wrr6");
    await user.selectOptions(dialog.getByLabelText("Type"), "AAAA");
    await paste(user, dialog.getByLabelText("IPv6 address"), "2001:db8::2");
    await user.click(dialog.getByRole("button", { name: "Add another record" }));
    [, secondField] = dialog.getAllByLabelText("IPv6 address");
    if (!secondField) throw new Error("missing IPv6 field");
    await paste(user, secondField, "2001:0db8::1");
    await paste(user, dialog.getByLabelText("Weighted Round Robin weights"), "80, 20");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));

    holdList = true;
    await user.click(await button("Save changes"));
    await screen.findByText("1 change saved.");
    expect(row("wrr6 AAAA").getByText("Weights: 20, 80")).toBeDefined();
    holdList = false;
    releaseAll(listReleases);

    // 3. Concurrent edit during save: Draft 1 submits ["192.0.2.9", "192.0.2.2"] with [10, 90] (so .2=90, .9=10);
    // while in flight, Draft 2 edits to ["192.0.2.2", "192.0.2.9"] with [10, 90] (so .2=10, .9=90).
    // When Draft 1 settles, Draft 2 must stay pending (not discarded!) and save [10, 90] on the server.
    await user.click(await button("Edit wrr4 A"));
    dialog = await inDialog("Edit wrr4 A");
    let [firstIp, secondIp] = dialog.getAllByLabelText("IPv4 address");
    if (!firstIp || !secondIp) throw new Error("missing IPv4 fields");
    await user.clear(firstIp);
    await paste(user, firstIp, "192.0.2.9");
    await user.clear(secondIp);
    await paste(user, secondIp, "192.0.2.2");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));

    holdBatch = true;
    await user.click(await button("Save changes"));
    await waitFor(() => {
      expect(batchReleases).toHaveLength(1);
    });

    // While Draft 1 is in flight, create Draft 2 with opposite IP order and weights "10, 90".
    await user.click(await button("Edit wrr4 A"));
    dialog = await inDialog("Edit wrr4 A");
    [firstIp, secondIp] = dialog.getAllByLabelText("IPv4 address");
    if (!firstIp || !secondIp) throw new Error("missing IPv4 fields");
    await user.clear(firstIp);
    await paste(user, firstIp, "192.0.2.2");
    await user.clear(secondIp);
    await paste(user, secondIp, "192.0.2.9");
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));

    // Release Draft 1 save: Draft 2 must survive as 1 pending change!
    holdBatch = false;
    releaseAll(batchReleases);
    await screen.findByText("1 change saved.");
    expect(await screen.findByText("1 pending change")).toBeDefined();

    // Save Draft 2 and verify final server weights are [10, 90] for ["192.0.2.2", "192.0.2.9"].
    await user.click(await button("Save changes"));
    await waitFor(() => {
      expect(screen.queryByText("1 pending change")).toBeNull();
    });
    const { items } = await api.rrsets(
      "example.net",
      { search: "wrr4", type: "A" },
      null,
      new AbortController().signal,
    );
    expect(items[0]?.records.map(raw)).toEqual(["192.0.2.2", "192.0.2.9"]);
    expect(items[0]?.weights).toEqual([10, 90]);
  });

  it("edits empty TXT, multi-string TXT in text mode, and CAA > 255 bytes without corruption", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=txtcheck");
    await screen.findByRole("button", { name: "Add record set" });

    // 1. Add empty TXT "" and multi-string TXT in text mode.
    await user.click(await button("Add record set"));
    let dialog = await inDialog("New record set");
    await paste(user, dialog.getByLabelText("Name"), "txtcheck");
    await user.selectOptions(dialog.getByLabelText("Type"), "TXT");
    await user.click(dialog.getByLabelText("Edit as text"));
    await paste(user, dialog.getByLabelText("One record per line"), '""\n"part1" "part2"');
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));
    await user.click(await button("Save changes"));
    await screen.findByText("1 change saved.");
    expect(await screen.findByText('""')).toBeDefined();
    expect(screen.getByText('"part1" "part2"')).toBeDefined();

    // Re-opening preserves both records without dropping empty TXT "".
    await user.click(await button("Edit txtcheck TXT"));
    dialog = await inDialog("Edit txtcheck TXT");
    await user.click(dialog.getByLabelText("Edit as text"));
    expect(dialog.getByLabelText<HTMLTextAreaElement>("One record per line").value).toBe(
      '""\n"part1" "part2"',
    );
    await user.click(dialog.getByRole("button", { name: "Cancel" }));

    // 2. Add a CAA record with value > 255 bytes: kept as a single quoted string.
    const longCaa = `https://ca.example.org/p/${"z".repeat(260)}`;
    await user.click(await button("Add record set"));
    dialog = await inDialog("New record set");
    await paste(user, dialog.getByLabelText("Name"), "txtcheck");
    await user.selectOptions(dialog.getByLabelText("Type"), "CAA");
    await paste(user, dialog.getByLabelText("Value"), longCaa);
    await user.click(dialog.getByRole("button", { name: "Add to pending changes" }));
    await user.click(await button("Save changes"));
    await screen.findByText("1 change saved.");
    const { items } = await api.rrsets(
      "example.net",
      { search: "txtcheck", type: "CAA" },
      null,
      new AbortController().signal,
    );
    expect(items[0]?.records).toEqual([`0 issue "${longCaa}"`]);
  });

  it("blocks ?override_name deep-link and prevents silent discard when pending drafts exist in another view", async () => {
    await api.login("admin", simulatedPassword);
    const zoneData = await api.zone("example.net", new AbortController().signal);

    function Harness({ zone }: { zone: Zone }) {
      const drafts = useDrafts();
      const [draftView, setDraftView] = useState("");
      const [seeded, setSeeded] = useState(false);
      if (!seeded) {
        setSeeded(true);
        drafts.put({
          name: untrusted("www"),
          type: "AAAA",
          base: null,
          value: { ttl: 300, records: [untrusted("2001:db8::99")] },
        });
      }
      const ctx: ZoneOutlet = {
        zone,
        reload: () => undefined,
        replace: () => undefined,
        drop: () => undefined,
        drafts,
        draftView,
        syncView: (next) => {
          setDraftView(next);
        },
        discardDrafts: () => {
          drafts.clear();
        },
        canEdit: true,
        canAdminister: true,
        hasDefaultView: true,
        firstAllowedView: "internal",
        canManageDnssec: true,
        canManageViews: true,
        canManageTransfers: true,
        canManageTsig: true,
        canManageGroupsBinding: true,
        canManageGenerate: true,
        canManageOptions: true,
        canManageCertificates: true,
        canDownloadCertificates: true,
        canManageZone: true,
      };
      return (
        <SessionProvider>
          <NotifyProvider>
            <UnsavedProvider>
              <Outlet context={ctx} />
            </UnsavedProvider>
          </NotifyProvider>
        </SessionProvider>
      );
    }

    const router = createMemoryRouter(
      [
        {
          path: "/zones/:zone",
          element: <Harness zone={zoneData} />,
          children: [{ index: true, element: <RecordsPage /> }],
        },
      ],
      {
        initialEntries: [
          "/zones/example.net?view=internal&override_name=host-42&override_type=A&override_ttl=300&override_value=192.0.2.42",
        ],
      },
    );
    const user = userEvent.setup();
    const { container } = render(<RouterProvider router={router} />);

    // Must NOT silently open and discard the override; shows a clear warning notice instead.
    expect(await screen.findByText("Pending changes in another view")).toBeDefined();
    expect(screen.queryByRole("dialog", { name: "Override host-42 A locally" })).toBeNull();
    expect(await seriousViolations(container)).toEqual([]);

    // Opening Add record set while !draftsMatch must NOT close and silently discard on apply.
    await user.click(await screen.findByRole("button", { name: "Add record set" }));
    const addDlg = await inDialog("New record set");
    await paste(user, addDlg.getByLabelText("Name"), "blocked-add");
    await paste(user, addDlg.getByLabelText("IPv4 address"), "192.0.2.77");
    await user.click(addDlg.getByRole("button", { name: "Add to pending changes" }));
    expect(
      await screen.findByText(
        "Save or discard your pending changes in the other view before applying changes here.",
      ),
    ).toBeDefined();
    expect(screen.getByRole("dialog", { name: "New record set" })).toBeDefined();
    await user.click(addDlg.getByRole("button", { name: "Cancel" }));
    await user.click(await screen.findByRole("button", { name: "Discard" }));

    // Discarding pending drafts in Default view automatically opens the pre-filled override dialog.
    await user.click(await screen.findByRole("button", { name: "Discard pending changes" }));
    const recDlg = await inDialog("Override host-42 A locally");
    expect(recDlg.getByLabelText<HTMLInputElement>("IPv4 address").value).toBe("192.0.2.42");
    await user.click(recDlg.getByRole("button", { name: "Add to pending changes" }));
    expect(await screen.findByText("1 pending change")).toBeDefined();
  });
});
