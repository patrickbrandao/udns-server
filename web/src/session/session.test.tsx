import { screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import * as transport from "../api/transport";
import { simulation } from "../mock/server";
import { simulatedPassword } from "../mock/state";
import { renderAs, renderAt } from "../test/render";

const field = (name: string) => screen.findByLabelText(name);

describe("sign-in", () => {
  it("asks for the account and goes on to the page that was asked for", async () => {
    const { user, router } = renderAt("/zones/example.net/dnssec");
    await user.type(await field("User name"), "viewer");
    await user.type(await field("Password"), `${simulatedPassword}{Enter}`);
    await screen.findByRole("heading", { level: 1, name: "example.net DNSSEC" });
    expect(router.state.location.pathname).toBe("/zones/example.net/dnssec");
    await waitFor(() => {
      expect(document.activeElement?.tagName).toBe("H1");
    });
  });

  it("explains missing fields and a wrong password, and keeps the user name", async () => {
    const { user } = renderAt("/login");
    await user.click(await screen.findByRole("button", { name: "Sign in" }));
    expect(screen.getByRole("alert").textContent).toContain("Enter the user name");
    await user.type(await field("User name"), "admin");
    await user.type(await field("Password"), "wrong{Enter}");
    expect(await screen.findByText("The user name or the password is wrong.")).toBeDefined();
    expect((await field("User name")).getAttribute("value")).toBe("admin");
  });

  it("offers a new attempt when the server does not answer", async () => {
    const spy = vi.spyOn(transport, "transport").mockRejectedValue(new TypeError("offline"));
    const { user } = renderAt("/zones");
    expect((await screen.findByRole("alert")).textContent).toContain("did not answer");
    spy.mockRestore();
    await user.click(screen.getByRole("button", { name: "Try again" }));
    await screen.findByRole("heading", { level: 1, name: "Sign in" });
  });

  it("signs out", async () => {
    const { user } = await renderAs("admin", "/zones");
    await user.click(screen.getByRole("link", { name: "Sign out" }));
    await screen.findByRole("heading", { level: 1, name: "Sign in" });
  });
});

describe("password change", () => {
  it("is required on the first access", async () => {
    const { user } = await renderAs("newcomer", "/zones");
    expect(await screen.findByText("Choose your own password")).toBeDefined();
    await user.type(await field("Current password"), "wrong");
    await user.type(await field("New password"), "short");
    await user.click(screen.getByRole("button", { name: "Change password" }));
    expect(screen.getByText("A password has from 12 to 128 characters.")).toBeDefined();
    expect(screen.getByText("It is different from the new password.")).toBeDefined();

    await user.clear(await field("New password"));
    await user.type(await field("New password"), "a long phrase of mine");
    await user.type(await field("Repeat the new password"), "a long phrase of mine");
    await user.click(screen.getByRole("button", { name: "Change password" }));
    expect(await screen.findByText("The current password is wrong.")).toBeDefined();

    await user.clear(await field("Current password"));
    await user.type(await field("Current password"), simulatedPassword);
    await user.click(screen.getByRole("button", { name: "Change password" }));
    await screen.findByRole("heading", { level: 1, name: "Zones" });
    expect(await screen.findByText(/No zone was assigned to your account/)).toBeDefined();
  });

  it("needs somebody signed in", async () => {
    renderAt("/password");
    await screen.findByRole("heading", { level: 1, name: "Sign in" });
  });
});

describe("end of the session", () => {
  it("asks for the password over the page and keeps what was typed", async () => {
    const { user } = await renderAs("admin", "/zones/new");
    await user.type(await field("Zone name"), "kept.example");
    simulation.expireSession();
    await user.type(await field("Name servers"), "ns1.example.net");
    await user.type(await field("Contact"), "hostmaster@example.net");
    await user.click(screen.getByRole("button", { name: "Create zone" }));

    const dialog = await screen.findByRole("dialog", { name: "Your session has ended" });
    expect(dialog.textContent).toContain("always 24 hours after the sign-in");
    const username = dialog.querySelector<HTMLInputElement>('input[autocomplete="username"]');
    expect(username?.value).toBe("admin");
    // The server did answer: that the session ended is not that it is away.
    expect(screen.queryByText(/The server is not answering/)).toBeNull();
    await user.type(within(dialog).getByLabelText("Password"), "wrong{Enter}");
    await within(dialog).findByText("The user name or the password is wrong.");
    await user.clear(within(dialog).getByLabelText("Password"));
    await user.type(within(dialog).getByLabelText("Password"), `${simulatedPassword}{Enter}`);
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).toBeNull();
    });
    expect((await field("Zone name")).getAttribute("value")).toBe("kept.example");
  });

  it("asks before another account takes the place of what was typed", async () => {
    const { user } = await renderAs("admin", "/zones/new");
    await user.type(await field("Zone name"), "kept.example");
    await user.click(screen.getByRole("button", { name: "Prototype controls" }));
    await user.click(screen.getByRole("button", { name: "End my session" }));
    const other = await screen.findByRole("button", { name: "Use another account" });
    await user.click(other);
    const question = within(
      await screen.findByRole("dialog", { name: "Discard what was not saved?" }),
    );
    expect(question.getByText("The new zone")).toBeDefined();
    await user.click(question.getByRole("button", { name: "Keep editing" }));
    expect(screen.getByRole("dialog", { name: "Your session has ended" })).toBeDefined();
    await user.click(other);
    await user.click(await screen.findByRole("button", { name: "Discard" }));
    await screen.findByRole("heading", { level: 1, name: "Sign in" });
  });

  it("lets another account in", async () => {
    const { user } = await renderAs("admin", "/zones");
    await user.click(screen.getByRole("button", { name: "Prototype controls" }));
    await user.click(screen.getByRole("button", { name: "End my session" }));
    await user.click(await screen.findByRole("button", { name: "Use another account" }));
    await screen.findByRole("heading", { level: 1, name: "Sign in" });
  });
});
