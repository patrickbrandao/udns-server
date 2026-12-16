import { act, screen, waitFor, within } from "@testing-library/react";
import type { UserEvent } from "@testing-library/user-event";
import { describe, expect, it, onTestFinished, vi } from "vitest";
import { api, setExpectedAccount } from "../api/client";
import * as transportModule from "../api/transport";
import { simulation } from "../mock/server";
import { simulatedPassword } from "../mock/state";
import { paste, renderAs } from "../test/render";

const button = (name: string | RegExp) => screen.findByRole("button", { name });
const { signal } = new AbortController();
const ended = "Your session has ended";

/** The window that the person can use: there is never another one, nor one that nothing reaches. */
async function onlyDialog(name: string) {
  const dialog = await screen.findByRole("dialog", { name });
  await waitFor(() => {
    expect(screen.getAllByRole("dialog")).toEqual([dialog]);
    expect(dialog.closest("[inert]")).toBeNull();
  });
  return within(dialog);
}

async function signInAgain(user: UserEvent) {
  const dialog = await onlyDialog(ended);
  await paste(user, dialog.getByLabelText("Password"), simulatedPassword);
  await user.click(dialog.getByRole("button", { name: "Sign in" }));
  await waitFor(() => {
    expect(screen.queryByRole("dialog", { name: ended })).toBeNull();
  });
}

/** Another TTL for www A, which waits in the bar. */
async function changeTtl(user: UserEvent, ttl: string) {
  await user.click(await button("Edit www A"));
  const form = within(await screen.findByRole("dialog", { name: "Edit www A" }));
  await user.clear(form.getByLabelText("TTL"));
  await paste(user, form.getByLabelText("TTL"), ttl);
  await user.click(form.getByRole("button", { name: "Add to pending changes" }));
}
const ttl = async () =>
  (await api.rrsets("example.net", { search: "www", type: "A" }, null, signal)).items[0]?.ttl;

describe("a session that ends while records are being saved", () => {
  it.each(["the bar", "the review"])("keeps the changes, saved from %s", async (from) => {
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    await changeTtl(user, "120");
    if (from === "the review") {
      await user.click(await button("Review"));
      const save = await button("Save 1 change");
      simulation.expireSession();
      await user.click(save);
    } else {
      simulation.expireSession();
      await user.click(await button("Save changes"));
    }

    await signInAgain(user);
    const review = await onlyDialog("Review pending changes");
    expect(review.getByText("Nothing was saved")).toBeDefined();
    expect(review.getByText("TTL 120")).toBeDefined();
    await user.click(review.getByRole("button", { name: "Save 1 change" }));
    await screen.findByText("1 change saved.");
    expect(await ttl()).toBe(120);
  });

  it("checks the changes again after signing in when the session ended before review", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    await changeTtl(user, "120");
    simulation.expireSession();
    await user.click(await button("Review"));
    await signInAgain(user);
    const review = await onlyDialog("Review pending changes");
    expect(review.getByText("TTL 120")).toBeDefined();
    await user.click(review.getByRole("button", { name: "Save 1 change" }));
    await screen.findByText("1 change saved.");
    expect(await ttl()).toBe(120);
  });
});

/** What the page sent to save, whatever became of it. */
function watchSaves() {
  const { transport } = transportModule;
  const sent: string[] = [];
  vi.spyOn(transportModule, "transport").mockImplementation((path, init) => {
    if (path.endsWith("/batches")) sent.push(init.body as string);
    return transport(path, init);
  });
  return sent;
}

describe("the window of a session that ended", () => {
  it("is only one for several refusals, and a late one does not bring it back", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    await changeTtl(user, "120");
    const { transport } = transportModule;
    const late: (() => void)[] = [];
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      const answer = await transport(path, init);
      if (path.endsWith("/late")) {
        await new Promise<void>((resolve) => {
          late.push(resolve);
        });
      }
      return answer;
    });
    simulation.expireSession();
    const zone = (name: string) => api.zone(name, signal).catch((error: unknown) => error);
    const held = zone("late");
    await act(() => Promise.all([zone("example.net"), zone("example.org")]));
    await waitFor(() => {
      expect(late).toHaveLength(1);
    });
    await signInAgain(user);
    await act(async () => {
      late[0]?.();
      await held;
    });
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.getByText("1 pending change")).toBeDefined();
  });

  it("stays after a wrong password, with the changes behind it", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    await changeTtl(user, "120");
    simulation.expireSession();
    await user.click(await button("Save changes"));
    const dialog = await onlyDialog(ended);
    await paste(user, dialog.getByLabelText("Password"), "wrong");
    await user.click(dialog.getByRole("button", { name: "Sign in" }));
    await dialog.findByText("The user name or the password is wrong.");
    await onlyDialog(ended);
    await user.clear(dialog.getByLabelText("Password"));
    await signInAgain(user);
    expect((await onlyDialog("Review pending changes")).getByText("TTL 120")).toBeDefined();
  });

  it("does not send the changes of an account as of another one", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    await changeTtl(user, "120");
    simulation.expireSession();
    await user.click(await button("Save changes"));
    const dialog = await onlyDialog(ended);
    const other = dialog.getByRole("button", { name: "Use another account" });
    await user.click(other);
    let question = await onlyDialog("Discard what was not saved?");
    expect(question.getByText("1 change to example.net")).toBeDefined();
    await user.click(question.getByRole("button", { name: "Keep editing" }));
    await onlyDialog(ended);
    await user.click(other);
    question = await onlyDialog("Discard what was not saved?");
    const sent = watchSaves();
    await user.click(question.getByRole("button", { name: "Discard" }));
    await screen.findByRole("heading", { level: 1, name: "Sign in" });
    expect(screen.queryByRole("dialog")).toBeNull();
    await paste(user, screen.getByLabelText("User name"), "admin");
    await paste(user, screen.getByLabelText("Password"), simulatedPassword);
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    await screen.findByRole("link", { name: "Your account, admin" });
    expect(screen.queryByText("1 pending change")).toBeNull();
    expect(sent).toEqual([]);
    expect(await ttl()).not.toBe(120);
  });

  it("comes when another account signs in in another tab, and not when it is the same", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    await changeTtl(user, "120");
    const tab = new BroadcastChannel("udns-session");
    onTestFinished(() => {
      tab.close();
    });
    const heard: unknown[] = [];
    const witness = new BroadcastChannel("udns-session");
    onTestFinished(() => {
      witness.close();
    });
    witness.onmessage = ({ data }: MessageEvent<unknown>) => heard.push(data);
    tab.postMessage("editor");
    await waitFor(() => {
      expect(heard).toEqual(["editor"]);
    });
    expect(screen.queryByRole("dialog")).toBeNull();
    tab.postMessage("admin");
    await signInAgain(user);
    expect(screen.getByText("1 pending change")).toBeDefined();
    // The other tabs learn that the session is of this account again.
    await waitFor(() => {
      expect(heard).toEqual(["editor", "admin", "editor"]);
    });
  });

  it("gives the form that was open back, with what was typed and the focus", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    await user.click(await button("Edit www A"));
    const field = (await onlyDialog("Edit www A")).getByLabelText("TTL");
    await user.clear(field);
    await paste(user, field, "4321");
    simulation.expireSession();
    await act(() => api.zone("example.net", signal).catch(() => undefined));
    await signInAgain(user);
    const form = await onlyDialog("Edit www A");
    expect(form.getByLabelText("TTL")).toBe(field);
    expect(field.getAttribute("value")).toBe("4321");
    await waitFor(() => {
      expect(document.activeElement).toBe(field);
    });
  });

  it("says what is lost when the password has to be changed first", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    await changeTtl(user, "120");
    setExpectedAccount(undefined);
    await api.login("admin", simulatedPassword);
    await api.updateUser(await api.user("editor", signal), { password: "a temporary phrase" });
    setExpectedAccount("editor");
    simulation.expireSession();
    await user.click(await button("Save changes"));
    const dialog = await onlyDialog(ended);
    await paste(user, dialog.getByLabelText("Password"), "a temporary phrase");
    await user.click(dialog.getByRole("button", { name: "Sign in" }));
    await screen.findByText("Not saved: 1 change to example.net.");
    await screen.findByRole("heading", { level: 1, name: /password/i });
    expect(screen.queryByRole("dialog")).toBeNull();
  });
});
