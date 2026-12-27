import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import type { UserEvent } from "@testing-library/user-event";
import { describe, expect, it, onTestFinished, vi } from "vitest";
import { api, setExpectedAccount } from "../api/client";
import * as transport from "../api/transport";
import { destination } from "../layout/destination";
import { simulation } from "../mock/server";
import { simulatedPassword } from "../mock/state";
import { seriousViolations } from "../test/axe";
import { paste, renderAs, renderAt } from "../test/render";
import { plain } from "../untrusted";
import { useSession } from "./context";
import { SessionProvider } from "./SessionProvider";

const field = (name: string) => screen.findByLabelText(name);

describe("sign-in", () => {
  it("asks for the account and goes on to the page that was asked for", async () => {
    const { user, router } = renderAt("/zones/example.net/dnssec");
    await paste(user, await field("User name"), "viewer");
    await paste(user, await field("Password"), simulatedPassword);
    await user.keyboard("{Enter}");
    await screen.findByRole("heading", { level: 1, name: "example.net DNSSEC" });
    expect(router.state.location.pathname).toBe("/zones/example.net/dnssec");
    await waitFor(() => {
      expect(document.activeElement?.tagName).toBe("H1");
    });
  });

  // For the browser both are addresses of another site, and going there fails.
  it.each(["//example.com/x", "/\\example.com/x"])(
    "goes to the zones when what was asked for is not a page here: %s",
    async (path) => {
      const { user, router } = renderAt(path);
      await paste(user, await field("User name"), "viewer");
      await paste(user, await field("Password"), simulatedPassword);
      await user.keyboard("{Enter}");
      await screen.findByRole("heading", { level: 1, name: "Zones" });
      expect(router.state.location.pathname).toBe("/zones");
    },
  );

  it.each([
    [{ from: "/zones/example.net?type=MX" }, "/zones/example.net?type=MX"],
    [{ from: "/" }, "/"],
    [{ from: "//example.com/x" }, "/zones"],
    [{ from: "/\\example.com/x" }, "/zones"],
    [{ from: "https://example.com/x" }, "/zones"],
    [{ from: "zones/example.net" }, "/zones"],
    [{ from: "" }, "/zones"],
    // The browser takes these characters out, and then it is the address of another site.
    [{ from: "/\t/example.com/x" }, "/zones"],
    [{ from: "/\n/example.com/x" }, "/zones"],
    [{ from: "/zones\u0000" }, "/zones"],
    [{ from: "/zones/a?name=\u0085" }, "/zones"],
    [{ from: "/.//example.com/x" }, "/zones"],
    // They would end the session that has just started, or ask for it again.
    [{ from: "/login" }, "/zones"],
    [{ from: "/Login/" }, "/zones"],
    [{ from: "/login?a=b" }, "/zones"],
    [{ from: "/login#x" }, "/zones"],
    [{ from: "/%6cogin" }, "/zones"],
    [{ from: "/zones/../login" }, "/zones"],
    [{ from: "/sign-out" }, "/zones"],
    [{ from: "/SIGN-OUT//" }, "/zones"],
    [{ from: "/./sign-out?x" }, "/zones"],
    [{ from: "/sign%2Dout" }, "/zones"],
    [{ from: "/zones/%zz" }, "/zones"],
    // Only those pages: not what has the same word in it.
    [{ from: "/zones/login" }, "/zones/login"],
    [{ from: "/login/x" }, "/login/x"],
    [{ from: "/password" }, "/password"],
    [{ from: "/zones/a%2Fb?name=%C3%A3#x" }, "/zones/a%2Fb?name=%C3%A3#x"],
    [{ from: 7 }, "/zones"],
    [{}, "/zones"],
    [null, "/zones"],
    ["/users", "/zones"],
  ])("takes from %j the address %s", (state, want) => {
    expect(destination(state)).toBe(want);
  });

  it("does not end at once the session that starts after a sign-out", async () => {
    const { user, router } = renderAt("/zones");
    await screen.findByRole("heading", { level: 1, name: "Sign in" });
    await act(() => router.navigate("/login", { state: { from: "/sign-out" } }));
    await paste(user, await field("User name"), "viewer");
    await paste(user, await field("Password"), simulatedPassword);
    await user.keyboard("{Enter}");
    await screen.findByRole("heading", { level: 1, name: "Zones" });
    expect(router.state.location.pathname).toBe("/zones");
  });

  it("goes to the whole address that was asked for, and leaves no other behind", async () => {
    const { user, router } = renderAt("/zones?search=shop");
    await screen.findByRole("heading", { level: 1, name: "Sign in" });
    // With the first address still there, Back would only return to the sign-in.
    expect(router.state.historyAction).toBe("REPLACE");
    expect(router.state.location.state).toEqual({ from: "/zones?search=shop" });
    await paste(user, await field("User name"), "admin");
    await paste(user, await field("Password"), simulatedPassword);
    await user.keyboard("{Enter}");
    await screen.findByRole("heading", { level: 1, name: "Zones" });
    expect(router.state.historyAction).toBe("REPLACE");
    expect((await field("Find a zone")).getAttribute("value")).toBe("shop");
  });

  it("says when to try again after too many attempts", async () => {
    const { user } = renderAt("/login");
    await paste(user, await field("User name"), "admin");
    await paste(user, await field("Password"), "wrong");
    const { transport: simulated } = transport;
    const spy = vi.spyOn(transport, "transport").mockImplementation(simulated);
    for (let attempt = 1; attempt <= 6; attempt++) {
      await user.click(screen.getByRole("button", { name: "Sign in" }));
      await waitFor(() => {
        expect(spy).toHaveBeenCalledTimes(attempt);
        expect(screen.getByRole("button", { name: "Sign in" }).hasAttribute("data-pending")).toBe(
          false,
        );
      });
    }
    expect(
      await screen.findByText("Too many failed attempts. You can try again in 15 minutes."),
    ).toBeDefined();
  });

  it("explains missing fields and a wrong password, and keeps the user name", async () => {
    const { user } = renderAt("/login");
    await user.click(await screen.findByRole("button", { name: "Sign in" }));
    expect(screen.getByRole("alert").textContent).toContain("Enter the user name");
    await paste(user, await field("User name"), "admin");
    await paste(user, await field("Password"), "wrong");
    await user.keyboard("{Enter}");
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

  it("warns and refuses to send credentials when the connection is not secure", async () => {
    Object.defineProperty(window, "isSecureContext", { value: false, configurable: true });
    const spy = vi.spyOn(transport, "transport");
    const { user, container } = renderAt("/login");
    expect(await screen.findByText("This connection is not encrypted")).toBeDefined();
    expect(screen.getByText(/Sign-in is refused over HTTP/)).toBeDefined();
    const submit = screen.getByRole<HTMLButtonElement>("button", { name: "Sign in" });
    expect(submit.disabled).toBe(true);
    await paste(user, await field("User name"), "admin");
    await paste(user, await field("Password"), simulatedPassword);
    const form = submit.closest("form");
    if (form === null) throw new Error("no form");
    fireEvent.submit(form);
    expect(spy.mock.calls.filter(([path]) => path === "/api/v1/session")).toEqual([]);
    expect(await seriousViolations(container)).toEqual([]);
  });

  it("signs out", async () => {
    const { user } = await renderAs("admin", "/zones");
    await user.click(screen.getByRole("link", { name: "Sign out" }));
    await screen.findByRole("heading", { level: 1, name: "Sign in" });
  });

  it("signs out and redirects to Sign in even when opened while account is still loading", async () => {
    await api.login("admin", simulatedPassword);
    const { transport: simulated } = transport;
    vi.spyOn(transport, "transport").mockImplementation((path, init) =>
      path === "/api/v1/me" ? new Promise(() => undefined) : simulated(path, init),
    );
    const { router } = renderAt("/sign-out");
    await screen.findByRole("heading", { level: 1, name: "Sign in" });
    expect(router.state.location.pathname).toBe("/login");
  });
});

describe("password change", () => {
  it("is required on the first access", async () => {
    const { user } = await renderAs("newcomer", "/zones");
    expect(await screen.findByText("Choose your own password")).toBeDefined();
    await paste(user, await field("Current password"), "wrong");
    await paste(user, await field("New password"), "short");
    await user.click(screen.getByRole("button", { name: "Change password" }));
    expect(screen.getByText("A password has from 12 to 128 characters.")).toBeDefined();
    expect(screen.getByText("It is different from the new password.")).toBeDefined();

    await user.clear(await field("New password"));
    await paste(user, await field("New password"), "a long phrase of mine");
    await paste(user, await field("Repeat the new password"), "a long phrase of mine");
    await user.click(screen.getByRole("button", { name: "Change password" }));
    expect(await screen.findByText("The current password is wrong.")).toBeDefined();

    await user.clear(await field("Current password"));
    await paste(user, await field("Current password"), simulatedPassword);
    await user.click(screen.getByRole("button", { name: "Change password" }));
    await screen.findByRole("heading", { level: 1, name: "Zones" });
    expect(await screen.findByText(/No zone was assigned to your account/)).toBeDefined();
  });

  async function change(user: UserEvent) {
    await paste(user, await field("Current password"), simulatedPassword);
    await paste(user, await field("New password"), "a long phrase of mine");
    await paste(user, await field("Repeat the new password"), "a long phrase of mine");
    await user.click(screen.getByRole("button", { name: "Change password" }));
  }

  it("goes back to the page that asked for it, and leaves nothing behind", async () => {
    const { user, router } = await renderAs("admin", "/account");
    await user.click(await screen.findByRole("link", { name: "Change password" }));
    await change(user);
    await screen.findByRole("heading", { level: 1, name: "Your account" });
    expect(router.state.location.pathname).toBe("/account");
    expect(router.state.historyAction).toBe("REPLACE");
    // Back does not open the form again.
    await act(() => router.navigate(-1));
    expect(router.state.location.pathname).toBe("/account");
  });

  it("needs somebody signed in, and is left once it is done", async () => {
    const { user, router } = renderAt("/password");
    await screen.findByRole("heading", { level: 1, name: "Sign in" });
    await paste(user, await field("User name"), "admin");
    await paste(user, await field("Password"), simulatedPassword);
    await user.keyboard("{Enter}");
    await screen.findByRole("heading", { level: 1, name: "Change password" });
    await change(user);
    await screen.findByRole("heading", { level: 1, name: "Zones" });
    expect(router.state.location.pathname).toBe("/zones");
  });

  it("renders AccountWait retry error on /password when loading the account fails with non-401", async () => {
    const spy = vi.spyOn(transport, "transport").mockRejectedValue(new TypeError("offline"));
    const { user } = renderAt("/password");
    expect((await screen.findByRole("alert")).textContent).toContain("did not answer");
    spy.mockRestore();
    await api.login("admin", simulatedPassword);
    await user.click(screen.getByRole("button", { name: "Try again" }));
    await screen.findByRole("heading", { level: 1, name: "Change password" });
  });
});

describe("end of the session", () => {
  it("is not what happens when nobody signed in yet", async () => {
    const seen: ReturnType<typeof useSession>[] = [];
    function Probe() {
      const session = useSession();
      seen.push(session);
      return session.account === null ? <p>Nobody</p> : null;
    }
    render(
      <SessionProvider>
        <Probe />
      </SessionProvider>,
    );
    await screen.findByText("Nobody");
    expect(seen.map(({ expired }) => expired)).not.toContain(true);
  });

  it("asks for the password over the page and keeps what was typed", async () => {
    const { user } = await renderAs("admin", "/zones/new");
    await paste(user, await field("Zone name"), "kept.example");
    simulation.expireSession();
    await paste(user, await field("Name servers"), "ns1.example.net");
    await paste(user, await field("Contact"), "hostmaster@example.net");
    await user.click(screen.getByRole("button", { name: "Create zone" }));

    const dialog = await screen.findByRole("dialog", { name: "Your session has ended" });
    expect(dialog.textContent).toContain("always 24 hours after the sign-in");
    const username = dialog.querySelector<HTMLInputElement>('input[autocomplete="username"]');
    expect(username?.value).toBe("admin");
    // The server did answer: that the session ended is not that it is away.
    expect(screen.queryByText(/The server is not answering/)).toBeNull();
    await paste(user, within(dialog).getByLabelText("Password"), "wrong");
    await user.keyboard("{Enter}");
    await within(dialog).findByText("The user name or the password is wrong.");
    await user.clear(within(dialog).getByLabelText("Password"));
    await paste(user, within(dialog).getByLabelText("Password"), simulatedPassword);
    await user.keyboard("{Enter}");
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).toBeNull();
    });
    expect((await field("Zone name")).getAttribute("value")).toBe("kept.example");
  });

  it("asks for the password also while the first one has to change", async () => {
    const { user } = await renderAs("newcomer", "/password");
    await paste(user, await field("Current password"), simulatedPassword);
    await paste(user, await field("New password"), "a long phrase of mine");
    await paste(user, await field("Repeat the new password"), "a long phrase of mine");
    simulation.expireSession();
    await user.click(screen.getByRole("button", { name: "Change password" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Your session has ended" }));
    await paste(user, dialog.getByLabelText("Password"), simulatedPassword);
    await user.keyboard("{Enter}");
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).toBeNull();
    });
    expect((await field("New password")).getAttribute("value")).toBe("a long phrase of mine");
    await user.click(screen.getByRole("button", { name: "Change password" }));
    await screen.findByRole("heading", { level: 1, name: "Zones" });
  });

  it("asks before another account takes the place of what was typed", async () => {
    const { user } = await renderAs("admin", "/zones/new");
    await paste(user, await field("Zone name"), "kept.example");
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

  it("does not become the one of who signed in in another tab, found by a refusal", async () => {
    const { user } = await renderAs("admin", "/users");
    await screen.findByRole("link", { name: "editor" });
    // As another tab does, where this page did not hear it.
    await api.login("viewer", simulatedPassword);
    await user.click(screen.getByRole("link", { name: "editor" }));
    const dialog = await screen.findByRole("dialog", { name: "Your session has ended" });
    expect(dialog.querySelector<HTMLInputElement>('input[name="username"]')?.value).toBe("admin");
    expect(screen.queryByText("Page not found")).toBeNull();
    await paste(user, within(dialog).getByLabelText("Password"), simulatedPassword);
    await user.keyboard("{Enter}");
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).toBeNull();
    });
    expect((await api.me(new AbortController().signal)).username).toBe("admin");
    expect(screen.getByRole("link", { name: "Your account, admin" })).toBeDefined();
  });

  it("warns and refuses to send the password on session expiry over an insecure connection", async () => {
    const { user } = await renderAs("admin", "/zones");
    await user.click(screen.getByRole("button", { name: "Prototype controls" }));
    await user.click(screen.getByRole("button", { name: "End my session" }));
    Object.defineProperty(window, "isSecureContext", { value: false, configurable: true });
    const dialog = within(await screen.findByRole("dialog", { name: "Your session has ended" }));
    const spy = vi.spyOn(transport, "transport");
    await paste(user, dialog.getByLabelText("Password"), simulatedPassword);
    const submit = dialog.getByRole<HTMLButtonElement>("button", { name: "Sign in" });
    expect(dialog.getByText("This connection is not encrypted")).toBeDefined();
    expect(submit.disabled).toBe(true);
    const form = submit.closest("form");
    if (form === null) throw new Error("no form");
    fireEvent.submit(form);
    expect(spy.mock.calls.filter(([path]) => path === "/api/v1/session")).toEqual([]);
  });

  it("lets another account in", async () => {
    const { user } = await renderAs("admin", "/zones");
    await user.click(screen.getByRole("button", { name: "Prototype controls" }));
    await user.click(screen.getByRole("button", { name: "End my session" }));
    await user.click(await screen.findByRole("button", { name: "Use another account" }));
    await screen.findByRole("heading", { level: 1, name: "Sign in" });
  });

  it("remembers another tab's sign-in announced while the account is loading", async () => {
    await api.login("admin", simulatedPassword);
    const { transport: simulated } = transport;
    let releaseMe: (() => void) | undefined;
    const meStarted = new Promise<void>((resolve) => {
      vi.spyOn(transport, "transport").mockImplementation(async (path, init) => {
        const answer = await simulated(path, init);
        if (path === "/api/v1/me") {
          resolve();
          await new Promise<void>((done) => {
            releaseMe = done;
          });
        }
        return answer;
      });
    });
    function Probe() {
      const { account, expired } = useSession();
      if (!account) return <p>Loading</p>;
      return (
        <p>
          {String(expired)}:{plain(account.username)}
        </p>
      );
    }
    render(
      <SessionProvider>
        <Probe />
      </SessionProvider>,
    );
    await meStarted;
    const tab = new BroadcastChannel("udns-session");
    const witness = new BroadcastChannel("udns-session");
    onTestFinished(() => {
      tab.close();
      witness.close();
    });
    const heard: unknown[] = [];
    witness.onmessage = ({ data }: MessageEvent<unknown>) => heard.push(data);
    tab.postMessage("editor");
    await waitFor(() => {
      expect(heard).toEqual(["editor"]);
    });
    releaseMe?.();
    expect(await screen.findByText("true:admin")).toBeDefined();
  });

  it("does not mark expired when the same account is announced while loading", async () => {
    await api.login("admin", simulatedPassword);
    const { transport: simulated } = transport;
    let releaseMe: (() => void) | undefined;
    const meStarted = new Promise<void>((resolve) => {
      vi.spyOn(transport, "transport").mockImplementation(async (path, init) => {
        const answer = await simulated(path, init);
        if (path === "/api/v1/me") {
          resolve();
          await new Promise<void>((done) => {
            releaseMe = done;
          });
        }
        return answer;
      });
    });
    function Probe() {
      const { account, expired } = useSession();
      if (!account) return <p>Loading</p>;
      return (
        <p>
          {String(expired)}:{plain(account.username)}
        </p>
      );
    }
    render(
      <SessionProvider>
        <Probe />
      </SessionProvider>,
    );
    await meStarted;
    const tab = new BroadcastChannel("udns-session");
    const witness = new BroadcastChannel("udns-session");
    onTestFinished(() => {
      tab.close();
      witness.close();
    });
    const heard: unknown[] = [];
    witness.onmessage = ({ data }: MessageEvent<unknown>) => heard.push(data);
    tab.postMessage("editor");
    tab.postMessage("admin");
    await waitFor(() => {
      expect(heard).toEqual(["editor", "admin"]);
    });
    releaseMe?.();
    expect(await screen.findByText("false:admin")).toBeDefined();
  });

  it("ignores a late initial /me answer that resolves after a sign-in", async () => {
    await api.login("viewer", simulatedPassword);
    const { transport: simulated } = transport;
    let releaseMe: (() => void) | undefined;
    const meStarted = new Promise<void>((resolve) => {
      vi.spyOn(transport, "transport").mockImplementation(async (path, init) => {
        const answer = await simulated(path, init);
        if (path === "/api/v1/me") {
          resolve();
          await new Promise<void>((done) => {
            releaseMe = done;
          });
        }
        return answer;
      });
    });
    const { user } = renderAt("/login");
    await meStarted;
    await paste(user, await field("User name"), "admin");
    await paste(user, await field("Password"), simulatedPassword);
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    await screen.findByRole("link", { name: "Your account, admin" });
    await act(async () => {
      releaseMe?.();
      await Promise.resolve();
    });
    expect(screen.getByRole("link", { name: "Your account, admin" })).toBeDefined();
  });

  it("ignores a late initial /me failure after a sign-in", async () => {
    const { transport: simulated } = transport;
    let releaseMe: (() => void) | undefined;
    const meStarted = new Promise<void>((resolve) => {
      vi.spyOn(transport, "transport").mockImplementation(async (path, init) => {
        const answer = await simulated(path, init);
        if (path === "/api/v1/me") {
          resolve();
          await new Promise<void>((done) => {
            releaseMe = done;
          });
        }
        return answer;
      });
    });
    const { user } = renderAt("/login");
    await meStarted;
    await paste(user, await field("User name"), "admin");
    await paste(user, await field("Password"), simulatedPassword);
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    await screen.findByRole("link", { name: "Your account, admin" });
    await act(async () => {
      releaseMe?.();
      await Promise.resolve();
    });
    expect(screen.getByRole("link", { name: "Your account, admin" })).toBeDefined();
    expect(screen.queryByRole("heading", { level: 1, name: "Sign in" })).toBeNull();
  });

  it("ignores a late /me from a 403 refusal after the session changes", async () => {
    const { transport: simulated } = transport;
    let holdForbiddenMe = false;
    let releaseMe: (() => void) | undefined;
    let meHeld!: () => void;
    const held = new Promise<void>((resolve) => {
      meHeld = resolve;
    });
    vi.spyOn(transport, "transport").mockImplementation(async (path, init) => {
      if (path === "/api/v1/me" && holdForbiddenMe) {
        holdForbiddenMe = false;
        meHeld();
        await new Promise<void>((done) => {
          releaseMe = done;
        });
        return Response.json({
          username: "viewer",
          email: null,
          administrator: false,
          must_change_password: false,
        });
      }
      if (path === "/api/v1/zones/forbidden-probe") {
        return Response.json(
          {
            type: "about:blank",
            title: "Forbidden",
            status: 403,
            code: "forbidden",
            detail: "No.",
          },
          { status: 403, headers: { "Content-Type": "application/problem+json" } },
        );
      }
      return simulated(path, init);
    });
    const { user } = await renderAs("admin", "/zones");
    holdForbiddenMe = true;
    await act(() =>
      api.zone("forbidden-probe", new AbortController().signal).catch(() => undefined),
    );
    await held;
    // End and re-sign in so turn.current advances before the held /me resolves.
    await user.click(screen.getByRole("button", { name: "Prototype controls" }));
    await user.click(screen.getByRole("button", { name: "End my session" }));
    const dialog = within(await screen.findByRole("dialog", { name: "Your session has ended" }));
    await paste(user, dialog.getByLabelText("Password"), simulatedPassword);
    await user.click(dialog.getByRole("button", { name: "Sign in" }));
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).toBeNull();
    });
    await act(async () => {
      releaseMe?.();
      await Promise.resolve();
    });
    expect(screen.queryByRole("dialog", { name: "Your session has ended" })).toBeNull();
    expect(screen.getByRole("link", { name: "Your account, admin" })).toBeDefined();
  });

  it("refuses to save as another account via X-UDNS-Account and asks for the page account's password", async () => {
    const { user } = await renderAs("admin", "/zones/example.net?name=www");
    await user.click(await screen.findByRole("button", { name: "Edit www A" }));
    const form = within(await screen.findByRole("dialog", { name: "Edit www A" }));
    await user.clear(form.getByLabelText("TTL"));
    await paste(user, form.getByLabelText("TTL"), "120");
    await user.click(form.getByRole("button", { name: "Add to pending changes" }));
    // Another account signs in without broadcasting (e.g., lost login response after cookie set).
    await api.login("editor", simulatedPassword);
    await user.click(await screen.findByRole("button", { name: "Save changes" }));
    const dialog = await screen.findByRole("dialog", { name: "Your session has ended" });
    expect(dialog.querySelector<HTMLInputElement>('input[name="username"]')?.value).toBe("admin");
    // Nothing was saved on the server under editor.
    setExpectedAccount(undefined);
    const { items } = await api.rrsets(
      "example.net",
      { search: "www", type: "A" },
      null,
      new AbortController().signal,
    );
    setExpectedAccount("admin");
    expect(items[0]?.ttl).not.toBe(120);
    await paste(user, within(dialog).getByLabelText("Password"), simulatedPassword);
    await user.click(within(dialog).getByRole("button", { name: "Sign in" }));
    const review = within(await screen.findByRole("dialog", { name: "Review pending changes" }));
    await user.click(review.getByRole("button", { name: "Save 1 change" }));
    await screen.findByText("1 change saved.");
  });
});
