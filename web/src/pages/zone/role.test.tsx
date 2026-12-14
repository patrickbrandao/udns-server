import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import type { UserEvent } from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { api } from "../../api/client";
import { simulatedPassword } from "../../mock/state";
import { seriousViolations } from "../../test/axe";
import { paste, renderAs } from "../../test/render";
import { raw } from "../../untrusted";

const button = (name: string | RegExp) => screen.findByRole("button", { name });
const inDialog = async (name: string) => within(await screen.findByRole("dialog", { name }));
const { signal } = new AbortController();
const onlyReads = "You can only read this zone now";

/** What an administrator does with the access of `editor` to example.net, in another browser. */
async function give(role: "viewer" | "nothing") {
  await api.login("admin", simulatedPassword);
  const { items } = await api.permissions("editor", null, signal);
  const current = items.find(({ zone }) => raw(zone) === raw("example.net"));
  if (current === undefined) throw new Error("no permission");
  if (role === "nothing") await api.deletePermission("editor", current);
  else await api.setPermission("editor", "example.net", role, current);
  await api.login("editor", simulatedPassword);
}

async function changeTtl(user: UserEvent) {
  await user.click(await button("Edit www A"));
  const form = await inDialog("Edit www A");
  await user.clear(form.getByLabelText("TTL"));
  await paste(user, form.getByLabelText("TTL"), "120");
  return form;
}
const add = "Add to pending changes";

/** Something that the server refuses to who only reads. */
const refused = () =>
  act(() =>
    api.saveBatch("example.net", []).then(
      () => {
        throw new Error("it was not refused");
      },
      () => undefined,
    ),
  );

describe("who loses the role in the zone", () => {
  it("is not offered to change it anymore, and still has what was pending", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    await user.click((await changeTtl(user)).getByRole("button", { name: add }));
    await user.click(screen.getByRole("checkbox", { name: "Select www AAAA" }));
    await give("viewer");
    await user.click(await button("Save changes"));
    const review = await inDialog("Review pending changes");
    await review.findByText(onlyReads);
    expect(review.getByText("Your role in this zone only allows reading.")).toBeDefined();
    expect(review.getByText("TTL 120")).toBeDefined();
    expect(review.queryByRole("button", { name: /Save|Edit/ })).toBeNull();
    expect(await seriousViolations(screen.getByRole("dialog"))).toEqual([]);
    await user.click(review.getByRole("button", { name: "Close" }));

    expect(screen.getByText(/You can only read this zone now: they cannot be saved/)).toBeDefined();
    for (const name of [/^Edit/, /^Delete/, /^Save/, "Add record set", /^Change TTL/]) {
      expect(screen.queryByRole("button", { name })).toBeNull();
    }
    expect(screen.queryByRole("checkbox", { name: /^Select/ })).toBeNull();
    expect(screen.queryByRole("link", { name: "TSIG keys" })).toBeNull();
    await user.click(await button("Discard all"));
    await waitFor(() => {
      expect(screen.queryByRole("region", { name: "Pending changes" })).toBeNull();
    });
  });

  it("keeps what is typed in a form, and cannot send it", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    const form = await changeTtl(user);
    await give("viewer");
    await refused();
    await form.findByText(onlyReads);
    expect(form.getByLabelText("TTL").getAttribute("value")).toBe("120");
    expect(form.queryByRole("button", { name: add })).toBeNull();
    const element = form.getByLabelText("TTL").closest("form");
    if (element === null) throw new Error("no form");
    fireEvent.submit(element);
    expect(screen.getByRole("dialog", { name: "Edit www A" })).toBeDefined();
  });

  it("cannot send the TTL that is typed for several sets", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    await user.click(await screen.findByRole("checkbox", { name: "Select www A" }));
    await user.click(await button(/^Change TTL/));
    const form = within(await screen.findByRole("dialog"));
    await give("viewer");
    await refused();
    await form.findByText(onlyReads);
    expect(form.queryByRole("button", { name: add })).toBeNull();
    form.getByRole("textbox").focus();
    await user.keyboard("{Enter}");
    expect(screen.getByRole("dialog")).toBeDefined();
    expect(screen.queryByText("1 pending change")).toBeNull();
  });

  it("sees what was not saved when the zone is out of reach", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=www");
    await user.click((await changeTtl(user)).getByRole("button", { name: add }));
    await give("nothing");
    await user.click(await button("Save changes"));
    await screen.findByRole("heading", { level: 1, name: "Zone not found" });
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.getByText("1 change was not saved")).toBeDefined();
    expect(screen.getByText("TTL 120")).toBeDefined();
  });

  it("reads what was lost with a section that is not for the new role", async () => {
    const { user } = await renderAs("editor", "/zones/example.net/tsig-keys");
    await user.click(await button("New key"));
    const form = await inDialog("New TSIG key");
    await paste(user, form.getByLabelText("Name"), "typed");
    await give("viewer");
    await user.click(form.getByRole("button", { name: "Create key" }));
    await screen.findByRole("heading", { level: 1, name: "Page not found" });
    const notice = screen.getByRole("alert");
    expect(notice.textContent).toContain("What you typed was not saved");
    expect(notice.textContent).toContain("The new key");
  });

  it("is not offered a restoration that was being looked at", async () => {
    const { user } = await renderAs("editor", "/zones/example.net/history");
    const [undo] = await screen.findAllByRole("button", { name: /^Undo/ });
    if (undo === undefined) throw new Error("nothing to undo");
    await user.click(undo);
    const dialog = within(await screen.findByRole("dialog"));
    const restore = await dialog.findByRole("button", { name: /^Restore \d/ });
    await give("viewer");
    await user.click(restore);
    await dialog.findByText("Nothing was restored");
    await waitFor(() => {
      expect(dialog.queryByRole("button", { name: /^Restore/ })).toBeNull();
    });
  });
});

it("says what was lost to who is not an administrator anymore", async () => {
  await api.login("admin", simulatedPassword);
  await api.updateUser(await api.user("editor", signal), { administrator: true });
  const { user } = await renderAs("admin", "/zones/new");
  await paste(user, await screen.findByLabelText("Zone name"), "typed.example");
  await paste(user, await screen.findByLabelText("Name servers"), "ns1.example.net");
  await paste(user, await screen.findByLabelText("Contact"), "hostmaster@example.net");
  await api.updateUser(await api.user("admin", signal), { administrator: false });
  await user.click(await button("Create zone"));
  await screen.findByRole("heading", { level: 1, name: "Page not found" });
  expect(screen.getByRole("alert").textContent).toContain("The new zone");
});
