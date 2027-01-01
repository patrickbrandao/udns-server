import { screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { api } from "./api/client";
import * as transportModule from "./api/transport";
import { scenario } from "./mock/scenario";
import { simulatedPassword } from "./mock/state";
import { paste, renderAs } from "./test/render";

const markup = '<img data-hostile src="x" onerror="alert(1)">';

/** Added to every text: HTML, what turns the text around, what cannot be seen, and Hebrew. */
const hostile = `${markup}\u202eexe.gnp\u2069\u200b\u00ad\u0007 שלום`;

/**
 * What the contract leaves nothing but printable ASCII in, besides dates: the interface refuses
 * the answer that has anything else there. Every other text is one to show.
 */
const codes = new Set(
  [
    "id version content_version batch next_cursor superseded_by supersedes role state code type kind",
    "item action inactive_reason origin ip method field algorithm",
    "dnssec denial next_denial next_step allowed_actions use digest dnskey record",
    "record_groups source_group merged_from group view",
    "slug tenant tenant_id views_mode default_view_role accessible_views capabilities",
    "private_status ds_state source format sha256_fingerprint fingerprint",
    "master_key_fingerprint account_key_thumbprint key_algorithm filename_base",
    "mode override_mode status position cidr linked_view source_view rule_id matched_rule_id",
    "effective_match_mode matched_on generate_rule_id linked_groups",
    "certificate_status certificate_key_id certificate_profile cert_id key_id scope challenge_type",
    "default_profile bundle_sha256 certificate_sha256 fullchain_sha256 intermediate_sha256",
    "private_key_sha256 public_key_sha256 pqc_format",
  ].flatMap((names) => names.split(" ")),
);

function poison(value: unknown, key = ""): unknown {
  if (Array.isArray(value)) return value.map((item) => poison(item, key));
  if (typeof value === "object" && value !== null) {
    return Object.fromEntries(
      Object.entries(value).map(([k, v]) => {
        // A TSIG key, named view, or record group identifier is ASCII-only in the contract.
        const label =
          k === "name" &&
          ("key_name" in value ||
            "allow_apex_ns" in value ||
            "networks" in value ||
            "is_default" in value ||
            (!("slug" in value) && "zone_count" in value && "rrset_count" in value));
        return [k, label ? v : poison(v, k)];
      }),
    );
  }
  if (typeof value !== "string" || codes.has(key) || /^\d{4}-\d\d-\d\dT/.test(value)) return value;
  return value + hostile;
}

/** Adds it to every text of every answer of the API. */
function poisonAnswers() {
  const { transport } = transportModule;
  vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
    // A name that came in an answer goes back in the next request.
    const written = JSON.stringify(hostile).slice(1, -1);
    const escaped = encodeURIComponent(hostile);
    const body = typeof init.body === "string" ? init.body.replaceAll(written, "") : undefined;
    const headers = new Headers(init.headers);
    const expected = headers.get("X-UDNS-Account");
    if (expected !== null) headers.set("X-UDNS-Account", expected.replaceAll(escaped, ""));
    const response = await transport(path.replaceAll(escaped, ""), {
      ...init,
      headers,
      ...(body !== undefined && { body }),
    });
    if (response.status === 204) return response;
    return new Response(JSON.stringify(poison(await response.json())), {
      status: response.status,
      headers: response.headers,
    });
  });
}

const hidden = /[\p{Cc}\p{Cf}\p{Co}\p{Cn}\p{Default_Ignorable_Code_Point}]/u;
const isolated = /\u2068([^\u2068\u2069]*)\u2069/g;

/** What is wrong in a text that has no mark of the page around it: an attribute, or a title. */
function problems(text: string, where: string, inBdi = false): string[] {
  const seen = `${where}: ${JSON.stringify(text)}`;
  return [
    ...(hidden.test(text.replace(isolated, "$1").replaceAll("\n", ""))
      ? [`hidden character in ${seen}`]
      : []),
    ...(!inBdi && /\p{Script=Hebrew}/u.test(text.replace(isolated, ""))
      ? [`no isolation in ${seen}`]
      : []),
  ];
}

/** What has no mark or no isolation in the whole window, and would deceive who reads it. */
function deceptions(): string[] {
  const found = problems(document.title, "the title of the window");
  for (const element of document.querySelectorAll("*")) {
    for (const { name, value } of element.attributes) {
      // An address is encoded, and a field has to have the text as it is: it says so beside it.
      if (name !== "value" && name !== "href") found.push(...problems(value, name));
    }
  }
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  while (walker.nextNode()) {
    const text = walker.currentNode.textContent ?? "";
    const parent = walker.currentNode.parentElement;
    if (parent?.closest("style, textarea") !== null) continue;
    const mark = parent.closest(".mark");
    if (mark === null)
      found.push(...problems(text, parent.tagName, parent.closest("bdi") !== null));
    else if (mark.getAttribute("data-mark") === "") found.push(`mark without a name: ${text}`);
  }
  return found;
}

function expectText(minimum = 1, text = markup) {
  expect(document.querySelector("[data-hostile]")).toBeNull();
  expect(document.body.textContent.split(text).length - 1).toBeGreaterThanOrEqual(minimum);
  expect(deceptions().join("\n")).toBe("");
}

describe("data is shown as text, never as HTML", () => {
  it.each([
    ["/zones", 100],
    ["/tree", 4],
    ["/search?q=www", 4],
    ["/zones/example.net", 60],
    ["/zones/example.net/generate", 4],
    ["/zones/2.0.192.in-addr.arpa/generate", 3],
    ["/zones/example.org/dnssec", 2],
    ["/zones/example.net/history", 20],
    ["/zones/example.net/tsig-keys", 4],
    ["/record-groups", 2],
    ["/record-groups/std-site-01", 4],
    ["/record-groups/std-site-01/zones", 2],
    ["/record-groups/std-site-01/history", 6],
    ["/record-groups/std-site-01/settings", 1],
    ["/account", 2],
    ["/tenants", 4],
    ["/tenants/acme", 4],
    ["/keys", 4],
    ["/keys/tsig", 2],
    ["/keys/tls", 4],
    ["/keys/system", 1],
    ["/users", 8],
    ["/users/editor", 4],
    ["/servers", 8],
    ["/logs", 3],
    ["/logs/audit", 20],
    ["/logs/access", 150],
  ])("in %s", async (path, minimum) => {
    const account = path === "/account" ? "editor" : "admin";
    poisonAnswers();
    await renderAs(account, path);
    await waitFor(() => {
      // Exactly the text of the answer, with nothing taken out: it is also what is copied.
      expectText(minimum, hostile);
    });
  });

  it.each([
    ["editor", "/account", [/^Revoke /], "dialog"],
    ["editor", "/zones/example.net/tsig-keys", [/^Delete /], "dialog"],
    ["editor", "/zones/example.net", [/^Edit .*www.* A$/], "dialog"],
    ["editor", "/zones/example.net", [/^Delete .*www.* A$/, "Review"], "dialog"],
    ["editor", "/zones/example.net/history", [/^Show /], "page"],
    ["editor", "/zones/example.net/history", [/^Show /, /^Compare with now/], "dialog"],
    ["editor", "/zones/example.net/history", [/^Show /, /^Restore the previous/], "dialog"],
    ["admin", "/zones/example.net/settings", ["Delete zone…"], "dialog"],
    ["admin", "/zones/example.net/settings", ["Delete zone…", "Delete zone"], "dialog"],
    ["admin", "/zones/example.org/dnssec", ["Confirm the DS"], "dialog"],
    ["admin", "/zones/example.com/dnssec", [], "page"],
    ["admin", "/servers", [/^Retire /], "dialog"],
    ["admin", "/servers", [/^Retire /, "Retire server"], "dialog"],
    ["admin", "/users/editor", ["Delete account…"], "dialog"],
    ["admin", "/users/editor", ["Reset password…"], "dialog"],
    ["admin", "/zones/example.net/settings", [], "page"],
    ["viewer", "/zones", [], "page"],
  ] as const)("in what opens: %s in %s, %j", async (account, path, steps, where) => {
    scenario.set({ server: "isolated" });
    poisonAnswers();
    const { user } = await renderAs(account, path);
    for (const name of steps) {
      const scope = screen.queryByRole("dialog") ?? document.body;
      const [target] = await within(scope).findAllByRole("button", { name });
      await user.click(target as Element);
    }
    if (where === "dialog") await screen.findByRole("dialog");
    await waitFor(() => {
      expect(document.querySelector(".loading")).toBeNull();
      expectText(1, hostile);
    });
  });

  it("in the notices of what was done", async () => {
    poisonAnswers();
    const { user } = await renderAs("admin", "/users/editor");
    await user.click((await screen.findAllByRole("button", { name: /^Make / }))[0] as Element);
    await screen.findByText(/is now/);
    expectText(1, hostile);
  });

  it("in the question about what was typed for a record", async () => {
    poisonAnswers();
    const { user } = await renderAs("editor", "/zones/example.net");
    const [edit] = await screen.findAllByRole("button", { name: /^Edit .*www.* A$/ });
    await user.click(edit as Element);
    const form = within(await screen.findByRole("dialog"));
    await paste(user, form.getByLabelText("TTL"), "1");
    await user.keyboard("{Escape}");
    await screen.findByText(/^What you typed for /);
    expectText(1, hostile);
  });

  it("in a TXT record, from the form to the list and the history", async () => {
    const { user } = await renderAs("editor", "/zones/example.net?name=_dmarc");
    await user.click(await screen.findByRole("button", { name: "Edit _dmarc TXT" }));
    const form = within(await screen.findByRole("dialog"));
    await user.clear(form.getByLabelText("Text"));
    await paste(user, form.getByLabelText("Text"), markup);
    await user.click(form.getByRole("button", { name: "Add to pending changes" }));
    const stored = `"${markup.replaceAll('"', '\\"')}"`;
    expect(await screen.findByText(stored)).toBeDefined();
    await user.click(screen.getByRole("button", { name: "Review" }));
    expect(within(await screen.findByRole("dialog")).getByText(stored)).toBeDefined();
    expect(document.querySelector("[data-hostile]")).toBeNull();
    scenario.set({ conflictNext: true });
    await user.click(screen.getByRole("button", { name: "Save 1 change" }));
    const mine = await screen.findByRole("region", { name: "Your value of _dmarc TXT" });
    expect(within(mine).getByText(stored)).toBeDefined();
    expect(document.querySelector("[data-hostile]")).toBeNull();
    await user.click(screen.getByRole("button", { name: "Use your value of _dmarc TXT" }));
    await user.click(screen.getByRole("button", { name: "Save 1 change" }));
    await screen.findByText("1 change saved.");
    expect((await screen.findAllByText(stored)).length).toBeGreaterThan(0);
    await user.click(screen.getByRole("link", { name: "History" }));
    await user.click(
      (await screen.findAllByRole("button", { name: /^Show 1 change/ }))[0] as Element,
    );
    expect(screen.getByText(stored)).toBeDefined();
    expect(document.querySelector("[data-hostile]")).toBeNull();
  });

  it.each([
    [`/zones/${encodeURIComponent(hostile)}`, "Zone not found"],
    [`/users/${encodeURIComponent(hostile)}`, "Account not found"],
    [`/no/${encodeURIComponent(hostile)}`, "Page not found"],
    [`/zones?search=${encodeURIComponent(hostile)}`, "Zones"],
  ])("in the name that an address brings: %s", async (path, heading) => {
    await renderAs("admin", path);
    await screen.findByRole("heading", { level: 1, name: heading });
    expectText(1, path.startsWith("/no") ? encodeURIComponent(hostile) : hostile);
  });

  it("in an error message, of a list and of a form", async () => {
    poisonAnswers();
    const { user } = await renderAs("admin", "/zones/new");
    await paste(user, await screen.findByLabelText("Zone name"), "example.net");
    await paste(user, screen.getByLabelText("Name servers"), "ns1.example.net");
    await paste(user, screen.getByLabelText("Contact"), "hostmaster@example.net");
    await user.click(screen.getByRole("button", { name: "Create zone" }));
    await screen.findByText(/^The zone example\.net already exists\./);
    expectText(1, hostile);
    await user.clear(screen.getByLabelText("Zone name"));
    await paste(user, screen.getByLabelText("Zone name"), markup);
    await user.click(screen.getByRole("button", { name: "Create zone" }));
    await screen.findByText(/is not a valid name/);
    expectText();
    scenario.set({ responses: "failing" });
    await user.clear(screen.getByLabelText("Zone name"));
    await paste(user, screen.getByLabelText("Zone name"), "new.example");
    await user.click(screen.getByRole("button", { name: "Create zone" }));
    await screen.findByText(/^The server could not read its database\./);
    expectText(1, hostile);
  });
});

describe("a name made to look like another one", () => {
  /** Who picks the name of a token is not always who reads it: here, the same person. */
  async function withToken(name: string) {
    await api.login("editor", simulatedPassword);
    await api.createToken({
      name,
      role: "viewer",
      zones: ["example.net"],
      acme_only: false,
      acme_name: null,
      expires_at: null,
    });
    return renderAs("editor", "/account");
  }

  it("does not turn around the question about a token", async () => {
    const { user } = await withToken("safe\u202egnp.exe");
    await user.click(await screen.findByRole("button", { name: "Revoke safe[U+202E]gnp.exe" }));
    const dialog = await screen.findByRole("dialog", { name: "Revoke token" });
    const name = dialog.querySelector("bdi");
    expect(name?.textContent).toBe("safe\u202egnp.exe");
    expect(name?.querySelector(".mark")?.getAttribute("data-mark")).toBe("U+202E");
    expect(name?.querySelector(".mark")?.textContent).toBe("\u202e");
    expect(deceptions().join("\n")).toBe("");
  });

  it("does not pass for the name of somebody else", async () => {
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      const response = await transport(path, init);
      if (path !== "/api/v1/users") return response;
      const text = await response.text();
      return new Response(text.replaceAll('"username":"viewer"', '"username":"ad\u200bmin"'));
    });
    await renderAs("admin", "/users");
    const links = await screen.findAllByRole("link", { name: /^ad.?min$/ });
    const marks = links.map((link) => link.querySelector(".mark")?.getAttribute("data-mark"));
    expect(marks.sort()).toEqual(["U+200B", undefined]);
  });

  it("is the one of the account that signs in again, as it is", async () => {
    const { transport } = transportModule;
    const name = "ed\u200bitor";
    const sent: unknown[] = [];
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      if (path === "/api/v1/session") sent.push(JSON.parse(init.body as string));
      const headers = new Headers(init.headers);
      if (headers.get("X-UDNS-Account") === encodeURIComponent(name)) {
        headers.set("X-UDNS-Account", "editor");
      }
      const response = await transport(path, { ...init, headers });
      if (path !== "/api/v1/me" || !response.ok) return response;
      return new Response(
        (await response.text()).replace('"username":"editor"', `"username":"${name}"`),
      );
    });
    const { user } = await renderAs("editor", "/account");
    await user.click(screen.getByRole("button", { name: "Prototype controls" }));
    await user.click(screen.getByRole("button", { name: "End my session" }));
    const dialog = await screen.findByRole("dialog", { name: "Your session has ended" });
    // Password managers look for the account by this field, which nobody sees.
    const field = dialog.querySelector<HTMLInputElement>('input[autocomplete="username"]');
    expect(field?.value).toBe(name);
    expect(dialog.querySelector(".mark")?.getAttribute("data-mark")).toBe("U+200B");
    await paste(user, within(dialog).getByLabelText("Password"), "x");
    await user.keyboard("{Enter}");
    await within(dialog).findByRole("alert");
    expect(sent.at(-1)).toEqual({ username: name, password: "x" });
  });

  it("is told to who types it", async () => {
    const { user } = await renderAs("editor", "/account");
    await user.click(await screen.findByRole("button", { name: "New token" }));
    const field = (await screen.findByRole("dialog")).querySelector("input");
    await paste(user, field as HTMLElement, "ad\u200bmin");
    const described = field?.getAttribute("aria-describedby")?.split(" ") ?? [];
    const text = described.map((id) => document.getElementById(id)?.textContent).join(" ");
    expect(text).toContain("It has characters that cannot be seen: ad\u200bmin");
    expect(document.querySelector(".mark")?.getAttribute("data-mark")).toBe("U+200B");
    expect(deceptions().join("\n")).toBe("");
  });

  it("is copied as it is", async () => {
    const { user } = await withToken("ad\u200bmin");
    const writeText = vi.spyOn(navigator.clipboard, "writeText");
    const { transport } = transportModule;
    vi.spyOn(transportModule, "transport").mockImplementation(async (path, init) => {
      const response = await transport(path, init);
      if (path !== "/api/v1/tokens" || init.method !== "POST") return response;
      const token = (await response.json()) as object;
      return new Response(JSON.stringify({ ...token, secret: "a\u200bb" }));
    });
    await user.click(await screen.findByRole("button", { name: "New token" }));
    const form = within(await screen.findByRole("dialog"));
    await paste(user, form.getByLabelText("Name"), "other");
    await paste(user, form.getByLabelText("Zone names"), "example.net");
    await user.click(form.getByRole("button", { name: "Create token" }));
    await user.click(await screen.findByRole("button", { name: "Copy token" }));
    expect(writeText).toHaveBeenCalledWith("a\u200bb");
  });

  it.each(["São João", "שלום", "می\u200cخواهم", "👩🏽\u200d💻 deploy"])(
    "is not what an honest one is taken for: %s",
    async (name) => {
      await withToken(name);
      const found = await screen.findByText(name);
      expect(found.closest("bdi")).not.toBeNull();
      expect(document.querySelector(".mark")).toBeNull();
    },
  );
});
