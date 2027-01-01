// The interface that the server delivers, with a real server behind it: every F2, F3 and F4 screen
// in its main flow and an error flow (sign-in, password, zones, reverse zones, records with dry-run
// simulation, DNSSEC with lost_private recovery, TSIG keys, servers, history and restoration,
// query logging global/per-zone, logged queries including 409 log_unavailable, debug mode, audit
// and access logs, operational status warnings, accounts, permissions and tokens), the role matrix
// of admin/editor/viewer, two administrators in the same account, what is undone while it is being
// saved, what is saved right after another save or with a session that ended, two tabs, and who
// loses the role in a zone.
import {
  checkTabOrder,
  controls,
  fail,
  goTo,
  inspect,
  newContext,
  open,
  settle,
} from "./harness.mjs";
import { first } from "./server.mjs";

const zone = "example.net";
const ipv6Reverse = "1.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa";

const button = (scope, name) => scope.getByRole("button", { name, exact: true });
const dialogOf = (page, name) => page.getByRole("dialog", { name, exact: true });

/** The answers that are errors, and that this flow asks for. */
const refusals = [
  "401 GET /api/v1/me",
  "401 POST /api/v1/session",
  "422 PUT /api/v1/me/password",
  "409 POST /api/v1/zones",
  "409 POST /api/v1/users",
  "409 POST /api/v1/tokens",
  "404 PUT /api/v1/users/grace/permissions/nothing.example",
  // Somebody else changed it first.
  "412 PATCH /api/v1/users/grace",
  `412 PUT /api/v1/users/grace/permissions/${zone}`,
  `412 POST /api/v1/zones/${zone}/batches`,
  `412 POST /api/v1/zones/${zone}/restore`,
  `412 POST /api/v1/zones/${zone}/dnssec/set-denial`,
  // F3 TSIG keys, Servers and DNSSEC lost_private error flows.
  `409 POST /api/v1/zones/${zone}/dnssec/confirm-ds-removed`,
  `422 POST /api/v1/zones/${zone}/tsig-keys`,
  `409 POST /api/v1/zones/${zone}/tsig-keys`,
  new RegExp(`^412 DELETE /api/v1/zones/${zone.replaceAll(".", "\\.")}/tsig-keys/[0-9a-f]+$`),
  // F6 Views error flows.
  `409 POST /api/v1/zones/${zone}/views`,
  `412 PUT /api/v1/zones/${zone}/views/internal`,
  // F18 Record Groups error flows.
  "409 POST /api/v1/record-groups",
  "409 DELETE /api/v1/record-groups/std-real",
  // F19 Tenants error flows.
  "409 DELETE /api/v1/tenants/real-tenant",
  // F20 Keys error flows (wrong password during reauth).
  "401 POST /api/v1/session/reauthenticate",
  // F21 $GENERATE error flows (invalid directive 422, stale PUT 412).
  "422 POST /api/v1/zones/0.18.198.in-addr.arpa/generate",
  /^412 PUT \/api\/v1\/zones\/0\.18\.198\.in-addr\.arpa\/generate\/[0-9A-Za-z_-]+$/,
  // F22 global search error flow (invalid RE2 regex 422).
  "422 GET /api/v1/search/records",
  // F23 zone certificates & managed keys error flows (duplicate key 409, invalid manual cert PEM 422).
  `409 POST /api/v1/zones/${zone}/keys`,
  `422 PUT /api/v1/zones/${zone}/certificate/upload`,
  "503 GET /api/v1/servers",
  // F4 query logging, debug mode, audit and access error flows.
  `412 PUT /api/v1/zones/${zone}/query-log`,
  "412 PUT /api/v1/debug",
  "409 GET /api/v1/query-log/entries",
  "401 GET /api/v1/query-log/entries",
  "400 GET /api/v1/query-log/entries",
  "400 GET /api/v1/audit",
  "400 GET /api/v1/access-log",
  // While the server restarts, and after it, for who had a session.
  "0 GET /api/v1/status",
  "502 GET /api/v1/status",
  "401 GET /api/v1/status",
  "401 PUT /api/v1/me/password",
  // A save with a session that ended, or of who cannot change the zone anymore, or see it.
  `401 POST /api/v1/zones/${zone}/batches`,
  `401 GET /api/v1/zones/${zone}`,
  `401 GET /api/v1/zones/${zone}/rrsets`,
  `403 POST /api/v1/zones/${zone}/batches`,
  `404 POST /api/v1/zones/${zone}/batches`,
  `404 GET /api/v1/zones/${zone}`,
  `404 GET /api/v1/zones/${zone}/rrsets`,
  // What this test puts in the place of the list.
  `503 GET /api/v1/zones/${zone}/rrsets`,
];

async function openReal(context, base, path, label) {
  return open(context, base + path, label, (response) => {
    const { pathname } = new URL(response.url());
    const hit = `${response.status()} ${response.request().method()} ${pathname}`;
    return refusals.some((entry) => (typeof entry === "string" ? entry === hit : entry.test(hit)));
  });
}

async function signIn(page, username, password) {
  await page.getByLabel("User name").fill(username);
  await page.getByLabel("Password").fill(password);
  await button(page, "Sign in").click();
}

/** The first page of an account whose password somebody else chose. */
async function changePassword(page, current, next, { checkError = false, check } = {}) {
  await page.getByRole("heading", { level: 1, name: "Change password" }).waitFor();
  await page.getByLabel("Current password").fill(current);
  if (checkError) {
    await page
      .getByLabel("New password", { exact: true })
      .fill(`${first.username}-too-predictable`);
    await page.getByLabel("Repeat the new password").fill(`${first.username}-too-predictable`);
    await button(page, "Change password").click();
    await page.getByText(/must not contain the user name/i).waitFor();
    await check(page, "password refused");
  }
  await page.getByLabel("New password", { exact: true }).fill(next);
  await page.getByLabel("Repeat the new password").fill(next);
  await button(page, "Change password").click();
  await page.getByRole("heading", { level: 1, name: "Zones", exact: true }).waitFor();
  await settle(page);
}

/** The session is in a cookie that no script reads, and nothing else is kept in the browser. */
async function checkKept(context, page, secrets, label) {
  const cookies = await context.cookies();
  const [cookie] = cookies;
  const right =
    cookies.length === 1 &&
    cookie.name === "__Host-udns-session" &&
    cookie.httpOnly &&
    cookie.secure &&
    cookie.sameSite === "Strict" &&
    cookie.path === "/";
  if (!right) {
    const seen = cookies.map((each) => ({ ...each, value: "" }));
    fail(`${label}: the cookies are ${JSON.stringify(seen)}`);
  }
  const kept = await page.evaluate(async () => ({
    script: document.cookie,
    storage: localStorage.length + sessionStorage.length,
    databases: (await indexedDB.databases()).length,
    caches: (await caches.keys()).length,
    address: location.href + JSON.stringify(history.state),
  }));
  if (kept.script !== "") fail(`${label}: a script reads the cookie`);
  if (kept.storage + kept.databases + kept.caches !== 0)
    fail(`${label}: the interface keeps something in the browser`);
  if (secrets.some((secret) => kept.address.includes(secret)))
    fail(`${label}: a secret is in the address or in the history`);
}

/**
 * Somebody else with the same account, in a session of their own: each session has its limit of
 * requests. Returns what asks the server. A change sends the version that the item has now, or
 * null when there is none yet.
 */
async function elsewhere(base, username, password) {
  let cookie = "";
  const ask = async (method, path, body, version) => {
    const headers = { "Content-Type": "application/json", "X-UDNS-Request": "web", Cookie: cookie };
    if (version === null) headers["If-None-Match"] = "*";
    else if (version !== undefined) headers["If-Match"] = `"${version}"`;
    const request = { method, headers, body: JSON.stringify(body) };
    const response = await fetch(`${base}/api/v1${path}`, request);
    if (!response.ok) throw new Error(`${method} ${path} answers ${response.status}`);
    const [session] = response.headers.getSetCookie();
    if (session !== undefined) cookie = session.split(";")[0];
    return response.status === 204 ? undefined : response.json();
  };
  await ask("POST", "/session", { username, password });
  return ask;
}

/** The limit is of requests in a second, and nobody is as fast as this test. */
const rest = (page) => page.waitForTimeout(1000);

/** Zones, new zone, reverse zone, settings (delete) and full admin menu visibility (no hidden screens). */
async function zonesAndReverse({ page, ask, check, label }) {
  // All administrator screens are visible in the real product build (zero hidden screens).
  for (const item of ["Record groups", "Tenants", "Keys", "Accounts", "Servers", "Logs"]) {
    if (!(await page.getByRole("link", { name: item, exact: true }).isVisible())) {
      fail(`${label}: main menu hides "${item}" from administrator`);
    }
  }
  // Real server without backup.key reports backup_disabled warning to administrators.
  await page.getByText("Automatic backups are not enabled.").waitFor();
  await rest(page);
  await page.getByRole("link", { name: "New zone", exact: true }).click();
  await page.getByRole("heading", { level: 1, name: "New zone", exact: true }).waitFor();
  await page.getByLabel("Zone name").fill(zone);
  await page.getByLabel("Name servers").fill("ns1.invalid.");
  await page.getByLabel("Contact").fill("hostmaster@invalid");
  await button(page, "Create zone").click();
  await page.getByRole("heading", { level: 1, name: `${zone} Records`, exact: true }).waitFor();
  await settle(page);
  // F3 TSIG keys tab is shown for administrators and editors.
  if (!(await page.getByRole("link", { name: "TSIG keys", exact: true }).isVisible())) {
    fail(`${label}: zone tabs hide "TSIG keys" from administrator`);
  }
  await check(page, "new zone created");

  // Error flow on New zone: duplicate zone.
  await goTo(page, "/zones/new", "New zone");
  await page.getByLabel("Zone name").fill(zone);
  await page.getByLabel("Name servers").fill("ns1.invalid.");
  await page.getByLabel("Contact").fill("hostmaster@invalid");
  await button(page, "Create zone").click();
  await page.getByText(/already exists/i).waitFor();
  await check(page, "zone that exists");

  // Create a disposable zone and delete it through Settings (main + error flow).
  await page.getByLabel("Zone name").fill("temp.example");
  await button(page, "Create zone").click();
  await page
    .getByRole("heading", { level: 1, name: "temp.example Records", exact: true })
    .waitFor();
  await settle(page);
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await page
    .getByRole("heading", { level: 1, name: "temp.example Settings", exact: true })
    .waitFor();
  await settle(page);
  if (!(await button(page, "Turn query logging on").isVisible())) {
    fail(`${label}: settings hides query logging from administrator`);
  }
  await button(page, "Delete zone…").click();
  const del = dialogOf(page, "Delete zone");
  await del.getByLabel("Type temp.example to confirm").fill("wrong");
  await button(del, "Delete zone").click();
  await del.getByText("Type temp.example exactly to continue.").waitFor();
  await check(page, "delete zone with wrong name");
  await del.getByLabel("Type temp.example to confirm").fill("temp.example");
  await button(del, "Delete zone").click();
  await page.getByRole("heading", { level: 1, name: "Zones", exact: true }).waitFor();
  await settle(page);

  // Reverse zones: error (invalid CIDR), partial existing (409 -> create only the other), classless /25, IPv6.
  await rest(page);
  await ask("POST", "/zones", {
    names: ["0.18.198.in-addr.arpa"],
    nameservers: ["ns1.invalid."],
    contact: "hostmaster.invalid.",
  });
  await page.getByRole("link", { name: "New reverse zone", exact: true }).click();
  await page.getByRole("heading", { level: 1, name: "New reverse zone", exact: true }).waitFor();
  const block = page.getByLabel("Block of addresses");
  await page.getByLabel("Name servers").fill("ns1.invalid.");
  await page.getByLabel("Contact").fill("hostmaster@invalid");
  await block.fill("2001:db8::1/32");
  await button(page, "Create zone").click();
  await page.getByText(/is not the first address/).waitFor();
  await check(page, "invalid reverse block");

  await block.fill("198.18.0.0/23");
  await button(page, "Create 2 zones").click();
  await page.getByText("No zone was created").waitFor();
  await page.getByText(/Already there/).waitFor();
  await check(page, "reverse block partly exists");
  await button(page, "Create only the other zone").click();
  await page.getByRole("heading", { level: 1, name: "Zones", exact: true }).waitFor();
  await settle(page);

  await rest(page);
  await goTo(page, "/zones/new-reverse", "New reverse zone");
  await page.getByLabel("Name servers").fill("ns1.invalid.");
  await page.getByLabel("Contact").fill("hostmaster@invalid");
  await page.getByLabel("Block of addresses").fill("198.51.100.128/25");
  await page.getByText("This block is smaller than /24").waitFor();
  await check(page, "classless reverse zone");
  await button(page, "Create zone").click();
  await page
    .getByRole("heading", { level: 1, name: "128/25.100.51.198.in-addr.arpa Records", exact: true })
    .waitFor();
  await settle(page);

  await ask("POST", "/zones", {
    names: [ipv6Reverse],
    nameservers: ["ns1.invalid."],
    contact: "hostmaster.invalid.",
  });
  await goTo(page, "/zones", "Zones");
  await page.getByLabel("Find a zone").fill(zone);
  await page.waitForURL(/\?search=example\.net/);
  await settle(page);
  await page.getByRole("link", { name: zone, exact: true }).waitFor();
  await check(page, "zones search");
}

/** Everything that the administrator does, until somebody else has an account. */
async function administrator({ context, base, check, label, mine, temporary }) {
  const page = await openReal(context, base, "/", label);
  await page.getByRole("heading", { level: 1, name: "Sign in", exact: true }).waitFor();
  await signIn(page, first.username, "another phrase");
  await page.getByRole("alert").waitFor();
  await check(page, "sign-in refused");
  await signIn(page, first.username, first.password);
  await changePassword(page, first.password, mine, { checkError: true, check });
  await checkKept(context, page, [mine, first.password], label);

  const ask = await elsewhere(base, first.username, mine);
  await zonesAndReverse({ page, ask, check, label });
  await rest(page);
  await goTo(page, "/users", "Accounts");
  await button(page, "New account").click();
  const form = dialogOf(page, "New account");
  await form.getByLabel("User name").fill(first.username);
  await form.getByLabel("Temporary password").fill(temporary);
  await button(form, "Create account").click();
  await form.locator(".field-error").waitFor();
  await check(page, "account that exists");
  await form.getByLabel("User name").fill("grace");
  await button(form, "Create account").click();
  await page.getByRole("heading", { level: 1, name: "Account grace", exact: true }).waitFor();
  await settle(page);

  await page.getByLabel("Give access to the zone").fill("nothing.example");
  await button(page, "Give access").click();
  await page.getByText("There is no zone with this name, or the account was deleted.").waitFor();
  await page.getByLabel("Give access to the zone").fill(zone);
  await button(page, "Give access").click();
  await button(page, `Make editor in ${zone}`).click();
  await button(page, `Make viewer in ${zone}`).waitFor();
  await check(page, "account with a zone");
  await checkTabOrder(page, `${label}, account with a zone`);
  return { page, ask };
}

/** Two administrators in the same account: what one does is not undone by the other. */
async function twoAdministrators({ page, ask, check, label }) {
  const read = () => ask("GET", "/users/grace");
  const meanwhile = async (change) => ask("PATCH", "/users/grace", change, (await read()).version);
  await meanwhile({ administrator: true });
  await rest(page);
  await goTo(page, "/users", "Accounts");
  await goTo(page, "/users/grace", "Account grace");
  const role = page.getByLabel("Administrator");
  if (!(await role.isChecked())) fail(`${label}: the role of grace is not on the page`);

  await page.getByLabel("Email").fill("grace@example.net");
  await meanwhile({ administrator: false, email: "theirs@example.net" });
  await button(page, "Save").click();
  await page.getByText("Nothing was saved: somebody changed this account").waitFor();
  await page.getByText("Current value on the server: theirs@example.net").waitFor();
  if (await role.isChecked()) fail(`${label}: the role that was taken away is still on the page`);
  await check(page, "account that somebody else changed");
  await button(page, "Save").click();
  await page.getByText("Account grace saved.").waitFor();
  const now = await read();
  if (now.administrator) fail(`${label}: saving the email gave the role back`);
  if (now.email !== "grace@example.net") fail(`${label}: the email is ${now.email}`);

  await rest(page);
  // The role in a zone, changed by somebody else after it was read.
  const path = `/users/grace/permissions/${zone}`;
  const { items } = await ask("GET", "/users/grace/permissions");
  await ask("PUT", path, { role: "viewer" }, items[0].version);
  await button(page, `Make viewer in ${zone}`).click();
  await page.getByText("Could not change the access").waitFor();
  await check(page, "permission that somebody else changed");
  await button(page, "Read what is there now").press("Enter");
  await button(page, `Make editor in ${zone}`).click();
  await button(page, `Make viewer in ${zone}`).waitFor();
}

/** What goes back while it is being saved ends as the person asked for last. */
async function undoneWhileSaving({ page, ask, check, label }) {
  await goTo(page, `/zones/${zone}`, `${zone} Records`);
  const pending = page.getByRole("region", { name: "Pending changes" });
  const ttl = async () => {
    const { items } = await ask("GET", `/zones/${zone}/rrsets?type=NS`);
    return items[0].ttl;
  };
  const change = async (value) => {
    await button(page, "Edit @ NS").click();
    const form = dialogOf(page, "Edit @ NS");
    await form.getByLabel("TTL").fill(String(value));
    await button(form, "Add to pending changes").click();
    await form.waitFor({ state: "detached" });
  };
  const before = await ttl();
  const ways = {
    undo: () => button(page, "Undo the change to @ NS").press("Enter"),
    "type it again": () => change(before),
    "discard all": async () => {
      await button(page, "Discard all").click();
      await button(dialogOf(page, "Discard what was not saved?"), "Discard").click();
    },
  };
  for (const [way, goBack] of Object.entries(ways)) {
    await rest(page);
    await change(before + 60);
    // The request waits on its way, and the person does not.
    let release;
    const held = new Promise((resolve) => (release = resolve));
    let arrived;
    const sent = new Promise((resolve) => (arrived = resolve));
    const hold = async (route) => {
      arrived();
      await held;
      await route.continue();
    };
    await page.route("**/batches", hold);
    await button(page, "Save changes").click();
    await sent;
    await goBack();
    await page.getByText("Undone while it was being saved").waitFor();
    if (way === "undo") await check(page, "change undone while it is being saved");
    release();
    await pending.getByText("1 pending change").waitFor();
    await page.unroute("**/batches", hold);
    if ((await ttl()) !== before + 60) fail(`${label}, ${way}: the first save did nothing`);
    if (way === "undo") await check(page, "way back of what was saved");
    await button(page, "Save changes").click();
    await pending.waitFor({ state: "detached" });
    const after = await ttl();
    if (after !== before) fail(`${label}, ${way}: the TTL is ${after}, want ${before}`);
  }
}

/** Writes another value in a field of the form of a set, and leaves it in the pending changes. */
async function edit(page, set, field, value) {
  await button(page, `Edit ${set}`).click();
  const form = dialogOf(page, `Edit ${set}`);
  await form.getByLabel(field, { exact: true }).fill(value);
  await button(form, "Add to pending changes").click();
  await form.waitFor({ state: "detached" });
}

/** The set of www, which has one address. */
async function readWww(ask) {
  const { items } = await ask("GET", `/zones/${zone}/rrsets?search=www&type=A`);
  return `${items[0].ttl} ${items[0].records.join()}`;
}

/** The status of the answer to a client with this token. */
async function askWith(base, token) {
  const response = await fetch(`${base}/api/v1/status`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  await response.arrayBuffer();
  return response.status;
}

/** Records screen: add via UI, review dry-run (valid + invalid), conflict resolution. */
async function recordsAndDryRun({ page, ask, check, label }) {
  await rest(page);
  await goTo(page, `/zones/${zone}`, `${zone} Records`);
  await button(page, "Add record set").click();
  let form = dialogOf(page, "New record set");
  await form.getByLabel("Name").fill("www");
  await form.getByLabel("TTL").fill("300");
  await form.getByLabel("IPv4 address").fill("192.0.2.1");
  await button(form, "Add to pending changes").click();
  await form.waitFor({ state: "detached" });

  await button(page, "Review").click();
  let review = dialogOf(page, "Review pending changes");
  await review.getByText("All of them are saved together, or none is.").waitFor();
  await check(page, "review dry-run valid");
  await button(review, "Save 1 change").click();
  await review.waitFor({ state: "detached" });
  await page.getByText("1 change saved.").waitFor();

  // Dry-run error flow: CNAME at www conflicts with existing A at www.
  await rest(page);
  await button(page, "Add record set").click();
  form = dialogOf(page, "New record set");
  await form.getByLabel("Name").fill("www");
  await form.getByLabel("Type", { exact: true }).selectOption("CNAME");
  await form.getByLabel("Target").fill("other.invalid.");
  await button(form, "Add to pending changes").click();
  await form.waitFor({ state: "detached" });

  await button(page, "Review").click();
  review = dialogOf(page, "Review pending changes");
  await review.getByText("The zone would not be valid with these changes").waitFor();
  if (await button(review, "Save 1 change").isEnabled()) {
    fail(`${label}: Save is enabled despite dry-run zone problems`);
  }
  await check(page, "review dry-run invalid");
  await button(review, "Undo the change to www CNAME").click();
  await button(review, "Close").click();
  await review.waitFor({ state: "detached" });

  // Conflict resolution on real server (412).
  await rest(page);
  await edit(page, "www A", "TTL", "500");
  const { items } = await ask("GET", `/zones/${zone}/rrsets?search=www&type=A`);
  await ask("POST", `/zones/${zone}/batches`, {
    changes: [
      {
        op: "put",
        name: "www",
        type: "A",
        version: items[0].version,
        ttl: 600,
        records: items[0].records,
      },
    ],
  });
  await button(page, "Save changes").click();
  review = dialogOf(page, "Review pending changes");
  await review.getByText("One change needs a decision. Your values are kept.").waitFor();
  await check(page, "records version conflict");
  await button(review, "Use your value of www A").click();
  await button(review, "Save 1 change").click();
  await review.waitFor({ state: "detached" });
  await page.getByText("1 change saved.").waitFor();
}

/** DNSSEC screen: ip6.arpa warning, enable (wait before DS), conflict, disable and cancel. */
async function dnssecFlow({ page, ask, check, label }) {
  await rest(page);
  await goTo(page, `/zones/${ipv6Reverse}/dnssec`, `${ipv6Reverse} DNSSEC`);
  await page.getByText(/NSEC3 takes many times the memory of NSEC/).waitFor();
  await check(page, "DNSSEC ip6.arpa warning");

  await rest(page);
  await goTo(page, `/zones/${zone}/dnssec`, `${zone} DNSSEC`);
  await page.getByText("This zone is not signed").waitFor();
  await button(page, "Turn DNSSEC on").click();
  await button(dialogOf(page, "Turn DNSSEC on"), "Sign the zone").click();
  await page.getByText("Signed, waiting before showing the DS").waitFor();
  await page.getByText(/The DS will appear after/).waitFor();
  if (await button(page, "Confirm the DS").isVisible()) {
    fail(`${label}: Confirm the DS is shown before the waiting period ends`);
  }
  await check(page, "DNSSEC waiting before DS");

  // Error flow: stale version (412) when another admin changes denial first.
  await rest(page);
  await button(page, "Change the proof of nonexistence").click();
  const dialog = dialogOf(page, "Change the proof of nonexistence");
  const current = await ask("GET", `/zones/${zone}/dnssec`);
  await ask("POST", `/zones/${zone}/dnssec/set-denial`, { denial: "nsec" }, current.version);
  await button(dialog, "Change").click();
  await dialog.getByText("Could not change DNSSEC").waitFor();
  await check(page, "DNSSEC version conflict");
  await button(dialog, "Cancel").click();
  await page.getByText(/does not exist: NSEC\./).waitFor();

  // Disable and cancel.
  await rest(page);
  await button(page, "Turn DNSSEC off").click();
  await button(dialogOf(page, "Turn DNSSEC off"), "Start turning off").click();
  await page.getByText("Turning DNSSEC off").waitFor();
  await check(page, "DNSSEC disabling");
  await button(page, "Keep DNSSEC on").click();
  await button(dialogOf(page, "Keep DNSSEC on"), "Keep it on").click();
  await page.getByText("Signed, waiting before showing the DS").waitFor();

  // Disable again and exercise secret_missing -> explicit lost_private: true recovery against real server.
  await rest(page);
  await button(page, "Turn DNSSEC off").click();
  await button(dialogOf(page, "Turn DNSSEC off"), "Start turning off").click();
  await page.getByText("Turning DNSSEC off").waitFor();
  let secretIntercepted = false;
  let sentLostPrivate = false;
  const interceptSecretMissing = async (route) => {
    if (!secretIntercepted && route.request().method() === "POST") {
      secretIntercepted = true;
      await route.fulfill({
        status: 409,
        headers: { "Content-Type": "application/problem+json" },
        body: JSON.stringify({
          type: "about:blank",
          title: "Conflict",
          status: 409,
          code: "secret_missing",
          detail:
            "The private part of a key of the zone has not arrived from the other servers yet. Wait for it.",
        }),
      });
      return;
    }
    if (route.request().method() === "POST") {
      const payload = JSON.parse(route.request().postData() ?? "{}");
      sentLostPrivate = payload.lost_private === true;
    }
    await route.continue();
  };
  await page.route(`**/api/v1/zones/${zone}/dnssec/confirm-ds-removed`, interceptSecretMissing);
  await button(page, "Confirm that the DS was removed").click();
  const confirmRemoved = dialogOf(page, "Confirm that the DS was removed");
  await button(confirmRemoved, "The DS was removed").click();
  await confirmRemoved.getByText("Private key permanently lost?").waitFor();
  await check(page, "DNSSEC secret missing recovery");
  await confirmRemoved
    .getByLabel(
      "The private key is permanently lost in every server, and no DS remains at the registrar",
    )
    .check();
  await button(confirmRemoved, "Proceed without the private key").click();
  await page.unroute(`**/api/v1/zones/${zone}/dnssec/confirm-ds-removed`, interceptSecretMissing);
  await page.getByText(/The signatures are removed after/).waitFor();
  if (!sentLostPrivate) fail(`${label}: confirm-ds-removed did not send lost_private: true`);
  await check(page, "DNSSEC lost_private confirmed");
}

/** TSIG keys screen against the real server: create, secret dialog, duplicate, 412 conflict, delete. */
async function tsigKeysFlow({ context, page, check, label, mine, temporary }) {
  await rest(page);
  await goTo(page, `/zones/${zone}/tsig-keys`, `${zone} TSIG keys`);
  await page.getByText("This zone has no TSIG keys.").waitFor();

  // Error flow 1: invalid label (422 invalid_request).
  await button(page, "New key").click();
  const form = dialogOf(page, "New TSIG key");
  await form.getByLabel("Name", { exact: true }).fill("BAD_KEY");
  await button(form, "Create key").click();
  await form.locator(".field-error").waitFor();
  await check(page, "TSIG key invalid name");

  // Main flow: create ACME-only HMAC-SHA-256 key, copy secret once, verify hidden after close.
  await form.getByLabel("Name", { exact: true }).fill("certbot");
  await form.getByLabel("At or below the name").fill(`www.${zone}`);
  await button(form, "Create key").click();
  const shown = dialogOf(page, `Key certbot.${zone} created`);
  await shown.waitFor();
  const secret = await shown.locator(".secret code").innerText();
  if (secret.length < 20) fail(`${label}: TSIG secret is unexpectedly short`);
  await button(shown, "Copy secret").click();
  await page.getByText("Copied: secret.").waitFor();
  await page.keyboard.press("Escape");
  if (!(await shown.isVisible())) fail(`${label}: Escape closed the only view of the TSIG secret`);
  await check(page, "TSIG key shown once");
  await button(shown, "I have copied it").click();
  await button(page, "Delete certbot").waitFor();
  if ((await page.content()).includes(secret)) {
    fail(`${label}: the TSIG secret stayed in the page after closing`);
  }
  await checkKept(context, page, [mine, temporary, secret], label);
  await check(page, "TSIG key on the list");

  // Error flow 2: duplicate key name (409 name_in_use).
  await rest(page);
  await button(page, "New key").click();
  const second = dialogOf(page, "New TSIG key");
  await second.getByLabel("Name", { exact: true }).fill("certbot");
  await button(second, "Create key").click();
  await second.getByText("This name is already in use.").waitFor();
  await check(page, "duplicate TSIG key");

  // Create a full-zone HMAC-SHA-512 key.
  await second.getByLabel("Name", { exact: true }).fill("updater");
  await second.getByLabel("Algorithm").selectOption("hmac-sha512");
  await second.getByLabel("Only ACME challenges").uncheck();
  await button(second, "Create key").click();
  await button(dialogOf(page, `Key updater.${zone} created`), "I have copied it").click();
  await button(page, "Delete updater").waitFor();

  // Error flow 3: real 412 version_conflict on DELETE (stale If-Match sent to real server).
  let staleSent = false;
  const staleMatch = async (route) => {
    if (!staleSent && route.request().method() === "DELETE") {
      staleSent = true;
      await route.continue({
        headers: {
          ...route.request().headers(),
          "if-match": '"00000000000000000000000000000001"',
        },
      });
      return;
    }
    await route.continue();
  };
  await page.route(`**/api/v1/zones/${zone}/tsig-keys/*`, staleMatch);
  await button(page, "Delete updater").click();
  let confirm = dialogOf(page, "Delete TSIG key");
  await button(confirm, "Delete key").click();
  await confirm.getByText("Could not delete the key").waitFor();
  await confirm.getByText("The key changed after it was read.").waitFor();
  await check(page, "TSIG key version conflict");
  await button(confirm, "Cancel").click();
  await confirm.waitFor({ state: "detached" });
  await page.unroute(`**/api/v1/zones/${zone}/tsig-keys/*`, staleMatch);

  // Cleanly delete both keys.
  for (const name of ["updater", "certbot"]) {
    await button(page, `Delete ${name}`).click();
    confirm = dialogOf(page, "Delete TSIG key");
    await button(confirm, "Delete key").click();
    await page.getByText(`Key ${name} deleted.`).waitFor();
  }
  await page.getByText("This zone has no TSIG keys.").waitFor();
}

/** Views screen and Records view selector against the real server: create, GeoIP warning, edit 412, override, missing view, delete. */
async function viewsFlow({ page, ask, check, label }) {
  await rest(page);
  await goTo(page, `/zones/${zone}/views`, `${zone} Views`);
  await page
    .getByText("This zone has no named views. Every query is answered from the default view.")
    .waitFor();

  // Client validation + create view with network and country (triggers GeoIP unavailable warning).
  await button(page, "New view").click();
  let form = dialogOf(page, "New view");
  await form.getByLabel("Name", { exact: true }).fill("default");
  await button(form, "Create view").click();
  await form.getByText("The name default is reserved for the default view.").waitFor();
  await form.getByLabel("Name", { exact: true }).fill("internal");
  await form.getByLabel("Priority", { exact: true }).fill("10");
  await form.getByLabel("Networks (CIDR)", { exact: true }).fill("192.0.2.0/24");
  await form.getByLabel("Countries (ISO alpha-2)", { exact: true }).fill("br");
  await button(form, "Create view").click();
  await page.getByText("View internal created.").waitFor();
  await page.getByText("GeoIP database unavailable").waitFor();
  await page.getByText("2 warnings for administrators.").waitFor();
  await check(page, "F6 views list with GeoIP warning");

  // Error flow 1: duplicate view name (409 name_in_use).
  await rest(page);
  await button(page, "New view").click();
  form = dialogOf(page, "New view");
  await form.getByLabel("Name", { exact: true }).fill("internal");
  await form.getByLabel("Networks (CIDR)", { exact: true }).fill("198.51.100.0/24");
  await button(form, "Create view").click();
  await form.getByText("This zone already has a view with this name.").waitFor();
  await check(page, "F6 duplicate view name");
  await button(form, "Cancel").click();
  await button(dialogOf(page, "Discard what was not saved?"), "Discard").click();

  // Error flow 2: real 412 version_conflict on PUT /views/internal, recovered with Read what is there now.
  await rest(page);
  await button(page, "Edit view internal").click();
  form = dialogOf(page, "Edit view internal");
  await form.getByLabel("Priority", { exact: true }).fill("5");
  const current = await ask("GET", `/zones/${zone}/views/internal`);
  await ask(
    "PUT",
    `/zones/${zone}/views/internal`,
    { priority: 15, networks: ["192.0.2.0/24"], countries: ["BR", "US"] },
    current.version,
  );
  await button(form, "Save view").click();
  await form.getByText("Could not save the view").waitFor();
  await form.getByText("Current priority").waitFor();
  await check(page, "F6 view edit 412 conflict");
  await button(form, "Read what is there now").click();
  await button(form, "Save view").click();
  await page.getByText("View internal saved.").waitFor();

  // Open Records for the view, add an override, review dry-run and save.
  await rest(page);
  await page.getByRole("link", { name: "Records in internal", exact: true }).click();
  await page.getByRole("heading", { level: 1, name: `${zone} Records`, exact: true }).waitFor();
  await settle(page);
  await page.getByText(/This view stores only overridden record sets\./).waitFor();
  await page.getByText(/No overridden record sets in this view\./).waitFor();
  if ((await page.getByLabel("View", { exact: true }).inputValue()) !== "internal") {
    fail(`${label}: Records view selector did not select internal`);
  }
  await button(page, "Add record set").click();
  const addDialog = dialogOf(page, "New record set");
  await addDialog.getByLabel("Name", { exact: true }).fill("www");
  await addDialog.getByLabel("TTL", { exact: true }).fill("60");
  await addDialog.getByLabel("IPv4 address", { exact: true }).fill("192.0.2.99");
  await button(addDialog, "Add to pending changes").click();
  await addDialog.waitFor({ state: "detached" });
  await button(page, "Review").click();
  const review = dialogOf(page, "Review pending changes");
  await review.getByText("All of them are saved together, or none is.").waitFor();
  await button(review, "Save 1 change").click();
  await review.waitFor({ state: "detached" });
  await page.getByText("1 change saved.").waitFor();
  await page.getByText("192.0.2.99").waitFor();
  await check(page, "F6 records in named view");

  // Nonexistent ?view= shows recovery state and returns to Default.
  await rest(page);
  await goTo(page, `/zones/${zone}?view=nonexistent`, `${zone} Records`);
  await page.getByText("View not found").waitFor();
  await check(page, "F6 missing view in records");
  await button(page, "Switch to Default view").click();
  await page.getByRole("table", { name: "Record sets" }).waitFor();

  // Return to Views, verify override count and delete view cleanly.
  await rest(page);
  await page.getByRole("link", { name: "Views", exact: true }).click();
  await page.getByRole("heading", { level: 1, name: `${zone} Views`, exact: true }).waitFor();
  await settle(page);
  await page.getByText("1 set").waitFor();
  await button(page, "Delete view internal").click();
  const confirm = dialogOf(page, "Delete view");
  await button(confirm, "Delete view").click();
  await page.getByText("View internal deleted.").waitFor();
  await page.getByText("GeoIP database unavailable").waitFor({ state: "detached" });
}

/** F18 Record Groups screen against the real server: create, dry-run impact, attach, override locally, 409 group_in_use -> force delete. */
async function recordGroupsFlow({ page, check }) {
  await rest(page);
  await page.getByRole("link", { name: "Record groups", exact: true }).click();
  await page.getByRole("heading", { level: 1, name: "Record groups", exact: true }).waitFor();
  await settle(page);

  await button(page, "New record group").click();
  const createForm = dialogOf(page, "New record group");
  await createForm.getByLabel("Name", { exact: true }).fill("std-real");
  await createForm.getByLabel("Description", { exact: true }).fill("Real server group");
  await button(createForm, "Create record group").click();
  await page.getByRole("heading", { level: 1, name: "std-real Records", exact: true }).waitFor();
  await settle(page);

  // Add a relative A record, preview impact (dry_run), and save.
  await button(page, "Add record set").click();
  const recForm = dialogOf(page, "New record set");
  await recForm.getByLabel("Name", { exact: true }).fill("cdn");
  await recForm.getByLabel("IPv4 address", { exact: true }).fill("192.0.2.88");
  await button(recForm, "Add to pending changes").click();
  await button(page, "Preview impact").click();
  const preview = dialogOf(page, "Review & preview impact");
  await preview.getByText("Impact preview: 0 linked zones").waitFor();
  await check(page, "F18 group impact preview");
  await button(preview, "Save 1 change").click();
  await preview.waitFor({ state: "detached" });
  await page.getByText("1 change saved.").waitFor();

  // Attach std-real to example.net.
  await rest(page);
  await page.getByRole("link", { name: "Linked zones", exact: true }).click();
  await page
    .getByRole("heading", { level: 1, name: "std-real Linked zones", exact: true })
    .waitFor();
  await settle(page);
  await button(page, "Attach to zones").click();
  const attachForm = dialogOf(page, "Attach record group to zones");
  await attachForm.getByLabel("Filter zones", { exact: true }).fill(zone);
  await attachForm.getByLabel(zone, { exact: true }).check();
  await button(attachForm, "Attach to zone").click();
  await page.getByText("Attached record group to 1 target.").waitFor();
  await check(page, "F18 group attached to real zone");

  // Inspect inherited record on example.net and create a local override.
  await rest(page);
  await goTo(page, `/zones/${zone}?name=cdn`, `${zone} Records`);
  await page.getByText("Group: std-real").waitFor();
  await check(page, "F18 inherited record on real zone");
  await button(page, "Override locally cdn A").click();
  const ovForm = dialogOf(page, "Override cdn A locally");
  await ovForm.getByLabel("IPv4 address", { exact: true }).fill("198.51.100.88");
  await ovForm.getByLabel("Override groups (block group merge)").check();
  await button(ovForm, "Add to pending changes").click();
  await button(page, "Save changes").click();
  await page.getByText("1 change saved.").waitFor();
  await page.getByText("Overrides groups").waitFor();
  // Clean up direct override so example.net remains tidy for subsequent flows.
  await button(page, "Delete cdn A").click();
  await button(page, "Save changes").click();
  await page.getByText("1 change saved.").waitFor();

  // Settings: try delete without force -> real 409 group_in_use, then force detach and delete!
  await rest(page);
  await goTo(page, "/record-groups/std-real/settings", "std-real Settings");
  await button(page, "Delete record group…").click();
  const delForm = dialogOf(page, "Delete record group");
  await delForm.getByLabel("Type std-real to confirm").fill("std-real");
  await button(delForm, "Delete record group").click();
  await delForm.getByText("Could not delete the record group").waitFor();
  await check(page, "F18 real 409 group_in_use");
  await delForm.getByLabel("Force detach and delete").check();
  await button(delForm, "Force detach and delete").click();
  await page.getByRole("heading", { level: 1, name: "Record groups", exact: true }).waitFor();
  await settle(page);
}

/** Servers screen against the real server: navigation, list, reload and error recovery. */
async function serversFlow({ page, check }) {
  await rest(page);
  await page.getByRole("link", { name: "Servers", exact: true }).click();
  await page.getByRole("heading", { level: 1, name: "Servers", exact: true }).waitFor();
  await settle(page);
  await button(page, "Read again").waitFor();
  await check(page, "servers list");

  // Error flow: API failure on GET /servers and recovery with Try again.
  let failOnce = true;
  const failServers = async (route) => {
    if (failOnce && route.request().method() === "GET") {
      failOnce = false;
      await route.fulfill({
        status: 503,
        headers: { "Content-Type": "application/problem+json" },
        body: JSON.stringify({
          type: "about:blank",
          title: "Service Unavailable",
          status: 503,
          code: "storage_unavailable",
          detail: "The server could not read its database.",
        }),
      });
      return;
    }
    await route.continue();
  };
  await page.route("**/api/v1/servers", failServers);
  await button(page, "Read again").click();
  await page.getByText("Could not load servers").waitFor();
  await check(page, "servers load error");
  await page.unroute("**/api/v1/servers", failServers);
  await button(page, "Try again").click();
  await page.getByText("Could not load servers").waitFor({ state: "detached" });
  await settle(page);
}

/** History and restoration: invalid dry-run, conflict + compare again, restore and compare with now. */
async function historyAndRestore({ page, ask, check, label }) {
  await rest(page);
  await goTo(page, `/zones/${zone}/history`, `${zone} History`);
  await page.getByText("via web interface, on ns1").first().waitFor();

  // Error flow 1: undoing the creation batch fails dry-run validation (cannot delete SOA/NS).
  await page
    .getByRole("button", { name: /^Undo this batch/ })
    .last()
    .click();
  const undo = dialogOf(page, "Undo a batch");
  await undo.getByText("The zone would not be valid with these values").waitFor();
  const blocked = undo.getByRole("button", { name: /^Restore \d+ sets?$/ });
  if (await blocked.isEnabled()) fail(`${label}: invalid restoration is enabled`);
  await check(page, "restore dry-run invalid");
  await button(undo, "Cancel").click();
  await undo.waitFor({ state: "detached" });

  // Main flow + Error flow 2 (412 conflict): restore previous www A, recover with Compare again.
  await rest(page);
  await page.getByLabel("Changes to the name").fill("www");
  await page.waitForURL(/\?name=www/);
  await settle(page);
  const show = page.getByRole("button", { name: /^Show \d+ change/ }).first();
  await show.waitFor();
  await show.click();
  await page
    .getByRole("button", { name: /^Restore the previous value of www A/ })
    .first()
    .click();
  const restore = dialogOf(page, "Restore a record set");
  await button(restore, "Restore 1 set").waitFor();

  // Another person edits www A while the dialog is open -> 412 -> Compare again -> restore succeeds.
  const { items } = await ask("GET", `/zones/${zone}/rrsets?search=www&type=A`);
  await ask("POST", `/zones/${zone}/batches`, {
    changes: [
      {
        op: "put",
        name: "www",
        type: "A",
        version: items[0].version,
        ttl: 777,
        records: items[0].records,
      },
    ],
  });
  await button(restore, "Restore 1 set").click();
  await restore.getByText("Nothing was restored").waitFor();
  await check(page, "restore version conflict");
  await button(restore, "Compare again").click();
  await restore.getByText("TTL 777").waitFor();
  await button(restore, "Restore 1 set").click();
  await page.getByText("Restored as a new change.").waitFor();

  // Compare with now on an earlier batch.
  await page.getByLabel("Changes to the name").fill("");
  await page.waitForURL((url) => !url.searchParams.has("name"));
  await settle(page);
  await page
    .getByRole("button", { name: /^Compare with now/ })
    .first()
    .click();
  const compare = dialogOf(page, "Compare with now");
  await compare.locator(".loading").waitFor({ state: "detached" });
  await check(page, "history compare with now");
  await button(compare, "Cancel").click();
}

/** F4 screens against the real server: zone/server query logging, debug mode, logged queries, audit and access. */
async function logsAndQueryLoggingFlow({ page, ask, check, label }) {
  // 1. Zone query logging: indefinite, 412 conflict + recovery, deadline, then listed under /logs.
  await rest(page);
  await goTo(page, `/zones/${zone}/settings`, `${zone} Settings`);
  await page.getByLabel("For how long").selectOption("");
  await button(page, "Turn query logging on").click();
  await page.getByText("The queries to this zone are being logged").waitFor();
  await page.getByText(/On for this zone, in every server, with no end set\./).waitFor();
  if (!(await page.getByRole("link", { name: "Change it", exact: true }).isVisible())) {
    fail(`${label}: ZoneLayout hides "Change it" link when zone query logging is on`);
  }
  await check(page, "F4 zone query logging on without end");

  // Trigger a real 412 version_conflict on PUT /zones/{zone}/query-log.
  const currentZone = await ask("GET", `/zones/${zone}`);
  await ask("PUT", `/zones/${zone}/query-log`, { enabled: true, hours: 4 }, currentZone.version);
  await button(page, "Turn query logging off").click();
  await page.getByText("Could not change query logging").waitFor();
  await check(page, "F4 zone query logging 412 conflict");
  await button(page, "Read what is there now").click();
  await page.getByText(/On for this zone, in every server, until/).waitFor();

  // 2. Main Logs screen (/logs): zones being logged, server query logging, debug mode, status banner & 412 conflict.
  await rest(page);
  await page.getByRole("link", { name: "Logs", exact: true }).click();
  await page
    .getByRole("heading", { level: 1, name: "Query logging and debug", exact: true })
    .waitFor();
  await settle(page);
  await page.getByRole("link", { name: zone, exact: true }).waitFor();

  await page.getByLabel("Keep debug mode on for").selectOption("4");
  await button(page, "Turn debug mode on").click();
  await button(page, "Turn debug mode off").waitFor();
  await button(page, "Turn query logging on").click();
  await button(page, "Turn query logging off").waitFor();

  // Status banner folds server query logging + debug mode + backup_disabled warning.
  const folded = page.getByText(
    "Query logging is on. Debug mode is on. 1 warning for administrators.",
  );
  await folded.waitFor();
  await folded.click();
  await page
    .getByText(/Every query to this server is being logged, with the address of who asks/)
    .waitFor();
  await page.getByText(/recording DNS and API requests with IP addresses/).waitFor();
  await page.getByText("Automatic backups are not enabled.").waitFor();
  await check(page, "F4 logs query logging and debug on");
  await folded.click();

  // Real 412 version_conflict on PUT /debug, recovered with Read what is there now.
  const currentDebug = await ask("GET", "/debug");
  await ask("PUT", "/debug", { enabled: false, hours: null }, currentDebug.version);
  await button(page, "Turn debug mode off").click();
  await page.getByText("Could not change debug mode").waitFor();
  await check(page, "F4 debug mode 412 conflict");
  await button(page, "Read what is there now").click();
  await button(page, "Turn debug mode on").waitFor();

  // Turn off server query logging and per-zone query logging cleanly.
  await button(page, "Turn query logging off").click();
  await button(page, "Turn query logging on").waitFor();
  await page.getByRole("link", { name: zone, exact: true }).click();
  await page.getByRole("heading", { level: 1, name: `${zone} Settings`, exact: true }).waitFor();
  await settle(page);
  await button(page, "Turn query logging off").click();
  await button(page, "Turn query logging on").waitFor();

  // 3. Logged queries (/logs/queries): empty file state + 400 malformed zone error.
  await rest(page);
  await goTo(page, "/logs/queries", "Logged queries");
  await page.getByText("No queries were logged yet.").waitFor();
  await check(page, "F4 logged queries empty", { buttons: false });
  await page.getByLabel("Zone", { exact: true }).fill("bad..zone");
  await page.getByText("Could not load the query log").waitFor();
  await check(page, "F4 logged queries invalid zone");
  await page.getByLabel("Zone", { exact: true }).fill("");
  await page.getByText("No queries were logged yet.").waitFor();

  // 4. Audit log (/logs/audit): real administrative actions, account filter, empty & 400 error.
  await rest(page);
  await page.getByRole("link", { name: "Audit", exact: true }).click();
  await page.getByRole("heading", { level: 1, name: "Audit", exact: true }).waitFor();
  await settle(page);
  await page.getByText("debug.set").first().waitFor();
  await page.getByText("query_log.set").first().waitFor();
  await page.getByText("zone.query_log").first().waitFor();
  await check(page, "F4 audit log", { buttons: (await button(page, "Load more").count()) > 0 });
  await page.getByLabel("Account", { exact: true }).fill("nobody");
  await page.getByText("Nothing was recorded for this account.").waitFor();
  await page.getByLabel("Account", { exact: true }).fill("bad account!");
  await page.getByText("Could not load the audit log").waitFor();
  await check(page, "F4 audit log invalid filter");
  await page.getByLabel("Account", { exact: true }).fill("");
  await page.getByText("debug.set").first().waitFor();

  // 5. Access log (/logs/access): real API requests, pagination if >100 items, filter & 400 error.
  await rest(page);
  await page.getByRole("link", { name: "Access", exact: true }).click();
  await page.getByRole("heading", { level: 1, name: "Access", exact: true }).waitFor();
  await settle(page);
  await page.getByRole("table", { name: "Access log" }).waitFor();
  const hasMoreAccess = (await button(page, "Load more").count()) > 0;
  await check(page, "F4 access log", { buttons: hasMoreAccess });
  if (hasMoreAccess) {
    await button(page, "Load more").click();
    await page.getByText(/in total\.|First \d+ shown\./).waitFor();
  }
  await page.getByLabel("Account", { exact: true }).fill("nobody");
  await page.getByText("Nothing was recorded for this account.").waitFor();
  await page.getByLabel("Account", { exact: true }).fill("bad account!");
  await page.getByText("Could not load the access log").waitFor();
  await check(page, "F4 access log invalid filter");
  await page.getByLabel("Account", { exact: true }).fill("");
  await page.getByRole("table", { name: "Access log" }).waitFor();
}

/** Real 409 log_unavailable when udns-server writes query logs to stdout instead of files. */
async function queryLogUnavailableFlow({ page, product, check, mine }) {
  await product.restart({ UDNS_LOG_QUERY: "stdout" });
  await goTo(page, "/logs/queries", "Logged queries");
  await signInAgain(page, mine);
  await page.getByText("Query log cannot be read here").waitFor();
  await page
    .getByText("The queries are not logged to a file of this server, so the API cannot read them.")
    .waitFor();
  await check(page, "F4 query log unavailable (409)");
}

/** Only the TTL, right after the address was saved: the row and the form have the new address. */
async function oneSaveAfterAnother({ page, ask, label }) {
  const pending = page.getByRole("region", { name: "Pending changes" });
  const lists = /\/rrsets(\?|$)/;
  let number = 1;
  for (const next of ["late", "failing"]) {
    await rest(page);
    await goTo(page, "/zones", "Zones");
    await goTo(page, `/zones/${zone}`, `${zone} Records`);
    number++;
    await edit(page, "www A", "IPv4 address", `192.0.2.${number}`);
    let release;
    const held = new Promise((resolve) => (release = resolve));
    let asked = 0;
    const instead = async (route) => {
      asked++;
      if (next === "failing") return route.fulfill({ status: 503, body: "" });
      await held;
      // The page may have given it up in the meantime.
      await route.continue().catch(() => undefined);
    };
    await page.route(lists, instead);
    await button(page, "Save changes").click();
    await pending.waitFor({ state: "detached" });
    const row = page.getByRole("row").filter({ has: button(page, "Edit www A") });
    await row.getByText(`192.0.2.${number}`).waitFor();
    await edit(page, "www A", "TTL", String(600 + number));
    await button(page, "Save changes").click();
    await pending.waitFor({ state: "detached" });
    release();
    await page.unroute(lists, instead);
    if (asked === 0) fail(`${label}, next reading ${next}: the list was not read again`);
    const want = `${600 + number} 192.0.2.${number}`;
    const now = await readWww(ask);
    if (now !== want) fail(`${label}, next reading ${next}: www is ${now}, want ${want}`);
  }
}

/** Ends the session of a page in the server. The page learns it with its next request. */
async function endSession(base, context) {
  const [{ name, value }] = await context.cookies();
  const response = await fetch(`${base}/api/v1/session`, {
    method: "DELETE",
    headers: { "X-UDNS-Request": "web", Cookie: `${name}=${value}` },
  });
  if (!response.ok) throw new Error(`the sign-out answers ${response.status}`);
}

/** The pending changes are saved after the new sign-in, wherever the save began. */
async function savedWithoutSession({ context, base, page, ask, check, label, mine }) {
  let ttl = 900;
  for (const from of ["bar", "review"]) {
    await rest(page);
    await goTo(page, "/zones", "Zones");
    await goTo(page, `/zones/${zone}`, `${zone} Records`);
    ttl++;
    await edit(page, "www A", "TTL", String(ttl));
    // The page also asks for the state of the server from time to time: here the save is first.
    let release;
    const held = new Promise((resolve) => (release = resolve));
    const hold = async (route) => {
      await held;
      await route.continue().catch(() => undefined);
    };
    await page.route("**/api/v1/status", hold);
    const review = dialogOf(page, "Review pending changes");
    if (from === "review") {
      await button(page, "Review").click();
      await review.getByText("All of them are saved together, or none is.").waitFor();
      await endSession(base, context);
      await button(review, "Save 1 change").click();
    } else {
      await endSession(base, context);
      await button(page, "Save changes").click();
    }
    await dialogOf(page, "Your session has ended").waitFor();
    if (await review.isVisible()) fail(`${label}, ${from}: two windows at the same time`);
    await check(page, `session that ended in a save from the ${from}`);
    // With the keyboard alone, from the field that has the focus.
    const signIn = dialogOf(page, "Your session has ended");
    await page.waitForFunction(() => document.activeElement?.type === "password");
    await page.keyboard.type("wrong");
    await page.keyboard.press("Enter");
    await signIn.getByText("The user name or the password is wrong.").waitFor();
    await signInAgain(page, mine);
    release();
    await page.unroute("**/api/v1/status", hold);
    await review.waitFor();
    await page.waitForFunction(
      () => document.activeElement?.closest('[role="dialog"]')?.checkVisibility() ?? false,
    );
    await check(page, `changes after the new sign-in, saved from the ${from}`);
    await button(review, "Save 1 change").click();
    await review.waitFor({ state: "detached" });
    const now = await readWww(ask);
    if (!now.startsWith(`${ttl} `)) fail(`${label}, ${from}: www is ${now}, want the TTL ${ttl}`);
  }
}

/** Who may not change the zone anymore, or not even see it, with something pending. */
async function lostRole({ page, base, check, label }, { mine }) {
  const ask = await elsewhere(base, first.username, mine);
  const path = `/users/grace/permissions/${zone}`;
  const version = async () => {
    const { items } = await ask("GET", "/users/grace/permissions");
    return items.find((each) => each.zone.startsWith(zone))?.version;
  };
  const before = await readWww(ask);
  const change = async () => {
    await rest(page);
    await goTo(page, "/zones", "Zones");
    await goTo(page, `/zones/${zone}`, `${zone} Records`);
    await edit(page, "www A", "TTL", "1234");
  };
  await change();
  await ask("PUT", path, { role: "viewer" }, await version());
  await button(page, "Save changes").click();
  const review = dialogOf(page, "Review pending changes");
  await review.getByText("You can only read this zone now").waitFor();
  if (await button(review, "Save 1 change").isVisible())
    fail(`${label}: who lost the role is still offered to save`);
  await check(page, "review of who lost the role");
  await button(review, "Close").click();
  await page.getByText("You can only read this zone now: they cannot be saved.").waitFor();
  for (const name of ["Edit www A", "Delete www A", "Add record set", "Save changes"])
    if (await button(page, name).isVisible())
      fail(`${label}: who lost the role is still offered "${name}"`);
  await check(page, "records of who lost the role");
  await button(page, "Discard all").click();
  await button(dialogOf(page, "Discard what was not saved?"), "Discard").click();

  await ask("PUT", path, { role: "editor" }, await version());
  await change();
  await ask("DELETE", path, undefined, await version());
  await button(page, "Save changes").click();
  await page.getByRole("heading", { level: 1, name: "Zone not found", exact: true }).waitFor();
  await page.getByText("1 change was not saved").waitFor();
  await page.getByText("TTL 1234").waitFor();
  await check(page, "zone out of the reach of who was changing it", { buttons: false });
  const now = await readWww(ask);
  if (now !== before) fail(`${label}: www is ${now}, want ${before}`);
  await ask("PUT", path, { role: "editor" }, null);
  // What was not saved is there until the person agrees to lose it.
  await page.getByRole("link", { name: "Go to the zones" }).click();
  await button(dialogOf(page, "Discard what was not saved?"), "Discard").click();
  await page.getByRole("heading", { level: 1, name: "Zones", exact: true }).waitFor();
}

/** What the new account does: its own password, and a token that is used and then revoked. */
async function newcomer({ context, base, product, check, label, mine, temporary }) {
  const page = await openReal(context, base, "/account", label);
  await signIn(page, "grace", temporary);
  await page.getByRole("heading", { level: 1, name: "Change password" }).waitFor();
  await check(page, "password that has to change");
  await page.getByLabel("Current password").fill(temporary);
  await page.getByLabel("New password", { exact: true }).fill(mine);
  await page.getByLabel("Repeat the new password").fill(mine);
  // The session may end also here, where the only way out is to choose a password.
  await product.restart();
  await button(page, "Change password").click();
  await signInAgain(page, temporary);
  await button(page, "Change password").click();
  await page.getByRole("heading", { level: 1, name: "Your account", exact: true }).waitFor();
  await settle(page);

  await button(page, "New token").click();
  const form = dialogOf(page, "New API token");
  await form.getByLabel("Name", { exact: true }).fill("lego");
  await form.getByLabel("Role").selectOption("editor");
  await form.getByLabel("Zone names").fill(zone);
  await button(form, "Create token").click();
  const shown = dialogOf(page, "Token lego created");
  const token = await shown.locator(".secret code").innerText();
  if ((await askWith(base, token)) !== 200) fail(`${label}: the new token does not work`);
  await check(page, "token shown once");
  await button(shown, "I have copied it").click();
  await button(page, "Revoke lego").waitFor();
  await check(page, "token on the list");
  if ((await page.content()).includes(token)) fail(`${label}: the token is still on the page`);
  await checkKept(context, page, [mine, temporary, token], label);

  // Error flow on account tokens: duplicate token name (409).
  await button(page, "New token").click();
  const dup = dialogOf(page, "New API token");
  await dup.getByLabel("Name", { exact: true }).fill("lego");
  await dup.getByLabel("Zone names").fill(zone);
  await button(dup, "Create token").click();
  await dup.locator(".field-error").waitFor();
  await check(page, "duplicate token name");
  await button(dup, "Cancel").click();
  const discard = dialogOf(page, "Discard what was not saved?");
  await button(discard, "Discard").click();

  await button(page, "Revoke lego").click();
  await button(dialogOf(page, "Revoke token"), "Revoke token").click();
  await page.getByText("Token lego revoked.").waitFor();
  const after = await askWith(base, token);
  if (after !== 401) fail(`${label}: a revoked token gets ${after}`);

  // What is for administrators is not there for this account.
  await goTo(page, "/users", "Page not found");
  await goTo(page, "/account", "Your account");
  return page;
}

/** Verifies editor and viewer only see actions the real API contract allows (specs/010). */
async function roleMatrixReal({ page, base, check, label }, { mine }) {
  const ask = await elsewhere(base, first.username, mine);
  const path = `/users/grace/permissions/${zone}`;
  const version = async () => {
    const { items } = await ask("GET", "/users/grace/permissions");
    return items.find((each) => each.zone.startsWith(zone))?.version;
  };
  const mustHide = async (what, patterns) => {
    const shown = await controls(page);
    for (const pattern of patterns) {
      const hit = shown.find((name) => pattern.test(name));
      if (hit !== undefined) fail(`${label} (${what}): shows forbidden control "${hit}"`);
    }
  };

  // Editor in example.net: can edit records, restore and manage TSIG keys; cannot administer zones/DNSSEC/users/servers/logs.
  await rest(page);
  await goTo(page, "/zones", "Zones");
  await mustHide("editor on /zones", [/^(Accounts|Servers|Logs|New zone|New reverse zone)$/]);
  if (await page.getByText("Automatic backups are not enabled.").isVisible()) {
    fail(`${label} (editor on /zones): shows administrator status warning`);
  }
  await goTo(page, `/zones/${zone}`, `${zone} Records`);
  await mustHide("editor on records", [/^Settings$/]);
  if (!(await page.getByRole("link", { name: "TSIG keys", exact: true }).isVisible())) {
    fail(`${label} (editor on records): missing TSIG keys tab`);
  }
  if (!(await button(page, "Add record set").isVisible())) {
    fail(`${label} (editor on records): missing Add record set`);
  }
  await goTo(page, `/zones/${zone}/tsig-keys`, `${zone} TSIG keys`);
  if (!(await button(page, "New key").isVisible())) {
    fail(`${label} (editor on TSIG keys): missing New key`);
  }
  await goTo(page, `/zones/${zone}/views`, `${zone} Views`);
  // Under F19 (specs/022), plain editor does not hold manage_views by default.
  await mustHide("editor on views", [/^(New view|Edit view |Delete view |Settings)$/]);
  await goTo(page, `/zones/${zone}/dnssec`, `${zone} DNSSEC`);
  await mustHide("editor on DNSSEC", [
    /^(Turn DNSSEC|Confirm |Change the |Cancel the key|Keep DNSSEC|Import key|Export private key|Settings)/,
  ]);
  await check(page, "editor on DNSSEC");
  await goTo(page, "/keys", "DNSSEC Keys");
  await mustHide("editor on /keys", [
    /^(Import DNSSEC key|Export DNSSEC key|Server TLS & ACME|System Keys)$/,
  ]);
  await goTo(page, "/keys/tsig", "TSIG Keys");
  await goTo(page, `/zones/${zone}/history`, `${zone} History`);
  if ((await page.getByRole("button", { name: /^Undo this batch/ }).count()) === 0) {
    fail(`${label} (editor on history): missing Undo this batch`);
  }
  for (const denied of [
    "/keys/tls",
    "/keys/system",
    "/users",
    "/servers",
    "/logs",
    "/logs/queries",
    "/logs/audit",
    "/logs/access",
    "/zones/new",
    "/zones/new-reverse",
    `/zones/${zone}/settings`,
  ]) {
    await goTo(page, denied, "Page not found");
  }

  // Viewer in example.net: read-only everywhere, no edit/restore/TSIG/admin actions.
  await rest(page);
  await ask("PUT", path, { role: "viewer" }, await version());
  await goTo(page, "/zones", "Zones");
  await goTo(page, `/zones/${zone}`, `${zone} Records`);
  await mustHide("viewer on records", [
    /^(Add record set|Edit |Delete |Select |Save |Settings|TSIG keys)/,
  ]);
  await check(page, "viewer on records");
  await goTo(page, `/zones/${zone}/dnssec`, `${zone} DNSSEC`);
  await mustHide("viewer on DNSSEC", [
    /^(Turn DNSSEC|Confirm |Change the |Cancel the key|Keep DNSSEC|Import key|Export private key|Settings|TSIG keys)/,
  ]);
  await goTo(page, "/keys", "DNSSEC Keys");
  await mustHide("viewer on /keys", [
    /^(TSIG Keys|Server TLS & ACME|System Keys|Import DNSSEC key|Export DNSSEC key)/,
  ]);
  await goTo(page, `/zones/${zone}/history`, `${zone} History`);
  await mustHide("viewer on history", [/^(Undo this batch|Compare with now|Restore )/]);
  await check(page, "viewer on history");
  await goTo(page, `/zones/${zone}/views`, `${zone} Views`);
  await mustHide("viewer on views", [/^(New view|Edit view |Delete view |Settings|TSIG keys)/]);
  await check(page, "viewer on views", { buttons: false });
  for (const denied of [
    "/keys/tsig",
    "/keys/tls",
    "/keys/system",
    `/zones/${zone}/tsig-keys`,
    `/zones/${zone}/settings`,
    "/servers",
    "/logs",
    "/logs/queries",
    "/logs/audit",
    "/logs/access",
  ]) {
    await goTo(page, denied, "Page not found");
  }

  // Viewer token creation only offers the viewer role.
  await goTo(page, "/account", "Your account");
  await button(page, "New token").click();
  const tokenDialog = dialogOf(page, "New API token");
  const roles = await tokenDialog.getByLabel("Role").locator("option").allInnerTexts();
  if (roles.length !== 1 || !roles[0].startsWith("Viewer")) {
    fail(`${label} (viewer token roles): offered ${JSON.stringify(roles)}`);
  }
  await button(tokenDialog, "Cancel").click();
  await tokenDialog.waitFor({ state: "detached" });

  // Restore editor role for the next flows.
  await ask("PUT", path, { role: "editor" }, await version());
  await goTo(page, "/account", "Your account");
}

/** Signs in again where the session ended, without leaving the page. */
async function signInAgain(page, password) {
  const dialog = dialogOf(page, "Your session has ended");
  await dialog.waitFor();
  await dialog.getByLabel("Password").fill(password);
  await button(dialog, "Sign in").click();
  await dialog.waitFor({ state: "detached" });
}

/** A session that the server does not know anymore, in the middle of a form. */
async function endedSession({ context, page, product, label, mine }) {
  await button(page, "New token").click();
  const form = dialogOf(page, "New API token");
  await form.getByLabel("Name", { exact: true }).fill("second");
  await form.getByLabel("Zone names").fill(zone);
  // Sessions are only in the memory of the server.
  await product.restart();
  await dialogOf(page, "Your session has ended").waitFor();
  await signInAgain(page, mine);
  const name = await form.getByLabel("Name", { exact: true }).inputValue();
  if (name !== "second") fail(`${label}: the name of the token was lost with the session`);
  await button(form, "Create token").click();
  await button(dialogOf(page, "Token second created"), "I have copied it").click();
  await button(page, "Revoke second").waitFor();

  await page.getByRole("link", { name: "Sign out" }).click();
  await page.getByRole("heading", { level: 1, name: "Sign in", exact: true }).waitFor();
  if ((await context.cookies()).length > 0)
    fail(`${label}: the cookie is there after the sign-out`);
}

/** A session whose time is over, which nobody ended. */
async function expiredSession({ context, page, product, check, label, mine }) {
  await product.restart({ UDNS_AUTH_SESSION_IDLE: "5s", UDNS_AUTH_SESSION_MAX: "5s" });
  await signInAgain(page, mine);
  // The page notices it by itself, as it asks for the state of the server.
  await dialogOf(page, "Your session has ended").waitFor();
  if ((await context.cookies()).length > 0) fail(`${label}: the cookie is there after its time`);
  await check(page, "session whose time is over");
}

/** Two tabs of the same browser: changes of admin are never saved as grace, in both race cases. */
async function twoTabs({ browser, theme, width, base, check, label, mine, grace }) {
  const ask = await elsewhere(base, first.username, mine);
  const tabs = await newContext(browser, theme, width);
  try {
    // Open tab2 on /login first while nobody is signed in, so it stays on the sign-in form.
    const tab2 = await openReal(tabs, base, "/login", `${label}, tab 2`);
    const tab1 = await openReal(tabs, base, "/login", `${label}, tab 1`);
    await signIn(tab1, first.username, mine);
    await tab1.getByRole("heading", { level: 1, name: "Zones", exact: true }).waitFor();
    await settle(tab1);

    // Case 1: another account (grace) signs in in tab2 while tab1 is loading /zones/example.net.
    await rest(tab1);
    let releaseMe;
    const heldMe = new Promise((resolve) => (releaseMe = resolve));
    let fetchedMe;
    const meReady = new Promise((resolve) => (fetchedMe = resolve));
    const holdMe = async (route) => {
      const response = await route.fetch();
      fetchedMe();
      await heldMe;
      await route.fulfill({ response });
    };
    await tab1.route("**/api/v1/me", holdMe);
    const loading = tab1.goto(`${base}/zones/${zone}`);
    await meReady;
    await signIn(tab2, "grace", grace);
    await tab2.getByRole("heading", { level: 1, name: "Zones", exact: true }).waitFor();
    releaseMe();
    await loading;
    await tab1.unroute("**/api/v1/me", holdMe);

    const dialog1 = dialogOf(tab1, "Your session has ended");
    await dialog1.waitFor();
    const who1 = await dialog1.locator('input[name="username"]').inputValue();
    if (who1 !== first.username) fail(`${label}, two tabs (loading): asks for ${who1}`);
    await check(tab1, "another account signed in while tab was loading");
    await signInAgain(tab1, mine);
    await tab1.getByRole("heading", { level: 1, name: `${zone} Records`, exact: true }).waitFor();
    await settle(tab1);

    // Put tab2 back on /login without ending admin's session on the server.
    const dialog2 = dialogOf(tab2, "Your session has ended");
    await dialog2.waitFor();
    await button(dialog2, "Use another account").click();
    await tab2.getByRole("heading", { level: 1, name: "Sign in", exact: true }).waitFor();

    // Case 2: grace's login response is lost after Set-Cookie is stored, so tab2 never broadcasts.
    await rest(tab1);
    const before = await readWww(ask);
    await edit(tab1, "www A", "TTL", "777");
    let releaseStatus;
    const heldStatus = new Promise((resolve) => (releaseStatus = resolve));
    const holdStatus = async (route) => {
      await heldStatus;
      await route.continue().catch(() => undefined);
    };
    await tab1.route("**/api/v1/status", holdStatus);

    const loseLogin = async (route) => {
      const response = await route.fetch();
      await route.fulfill({
        status: response.status(),
        headers: response.headers(),
        body: '{"username":',
      });
    };
    await tab2.route("**/api/v1/session", loseLogin);
    await signIn(tab2, "grace", grace);
    await tab2.getByRole("alert").waitFor();
    await tab2.unroute("**/api/v1/session", loseLogin);

    await button(tab1, "Save changes").click();
    await dialog1.waitFor();
    const who2 = await dialog1.locator('input[name="username"]').inputValue();
    if (who2 !== first.username) fail(`${label}, two tabs (lost login): asks for ${who2}`);
    const afterRefusal = await readWww(ask);
    if (afterRefusal !== before) {
      fail(`${label}, two tabs (lost login): saved as grace (${afterRefusal}), want ${before}`);
    }
    await check(tab1, "another account signed in with lost login response");
    await signInAgain(tab1, mine);
    releaseStatus();
    await tab1.unroute("**/api/v1/status", holdStatus);

    const review = dialogOf(tab1, "Review pending changes");
    await review.waitFor();
    await button(review, "Save 1 change").click();
    await review.waitFor({ state: "detached" });
    const saved = await readWww(ask);
    if (!saved.startsWith("777 ")) fail(`${label}, two tabs: www is ${saved}, want TTL 777`);
    const { items } = await ask("GET", `/zones/${zone}/history?name=www&type=A`);
    if (items[0]?.author !== first.username) {
      fail(`${label}, two tabs: batch author is ${items[0]?.author}, want ${first.username}`);
    }
  } finally {
    await tabs.close();
  }
}

/** F19 multi-tenancy and granular UserPage permissions matrix against the real Go server. */
async function tenantsRealFlow({ page, check }) {
  await rest(page);
  await goTo(page, "/tenants", "Tenants");
  await check(page, "tenants list");
  await button(page, "New tenant").click();
  const dialog = dialogOf(page, "New tenant");
  await dialog.getByLabel("Slug", { exact: true }).fill("real-tenant");
  await dialog.getByLabel("Name", { exact: true }).fill("Real Tenant");
  await dialog.getByLabel("Max zones", { exact: true }).fill("2");
  await dialog.getByLabel("Allowed zone suffixes", { exact: true }).fill("real-tenant.example");
  await button(dialog, "Create tenant").click();
  await page.getByRole("heading", { level: 1, name: "Tenant real-tenant", exact: true }).waitFor();
  await settle(page);
  await check(page, "tenant detail");

  await page.getByLabel("Add existing account", { exact: true }).fill("grace");
  await button(page, "Add tenant member").click();
  await page.getByText(/grace is now tenant_viewer in tenant/).waitFor();

  // Verify UserPage shows the 3 sections and Tenants membership.
  await goTo(page, "/users/grace", "Account grace");
  await page.getByRole("link", { name: "real-tenant", exact: true }).waitFor();
  await button(page, `Configure ${zone}`).click();
  const panel = page.getByRole("region", { name: `Configure ${zone}` });
  await panel.waitFor();
  await check(page, "user granular matrix");
  await button(panel, "Close").click();

  // Return to tenant, test 409 tenant_in_use and force-delete.
  await goTo(page, "/tenants/real-tenant", "Tenant real-tenant");
  await button(page, "Delete tenant…").click();
  const delDialog = dialogOf(page, "Delete tenant");
  await delDialog
    .getByLabel("Type the tenant slug to confirm", { exact: true })
    .fill("real-tenant");
  await button(delDialog, "Delete tenant").click();
  await delDialog.getByText("Could not delete the tenant").waitFor();
  await check(page, "tenant in use error");
  await delDialog.getByLabel("Force remove members and delete", { exact: true }).check();
  await button(delDialog, "Delete tenant").click();
  await page.getByRole("heading", { level: 1, name: "Tenants", exact: true }).waitFor();
  await settle(page);
}

/** F20 Private Keys management against the real Go server: /keys 4 tabs, TSIG Base64 & BIND-conf import/edit/rotate/export + reauth, DNSSEC export, CSR, System secret & master.key rotation, and opt-in token scopes. */
async function keysRealFlow({ context, page, ask, check, label, mine, temporary }) {
  await rest(page);
  await goTo(page, "/keys", "DNSSEC Keys");
  await check(page, "F20 DNSSEC Keys inventory");

  // TSIG Keys inventory: import Base64 secret, edit scope, rotate, export (with reauth error + success), delete.
  await goTo(page, "/keys/tsig", "TSIG Keys");
  await check(page, "F20 TSIG Keys inventory");
  const tsigSecret = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=";
  await button(page, "New TSIG key").click();
  const createDlg = dialogOf(page, "New TSIG key");
  await createDlg.getByLabel("Zone", { exact: true }).selectOption(zone);
  await createDlg.getByLabel("Import existing Base64 secret").check();
  await createDlg.getByLabel("Name", { exact: true }).fill("real-xfr");
  await createDlg.getByLabel("Existing secret (Base64)").fill(tsigSecret);
  await button(createDlg, "Create key").click();
  const createdDlg = dialogOf(page, `Key real-xfr.${zone} created`);
  await createdDlg.waitFor();
  await button(createdDlg, "I have copied it").click();

  await button(page, `Edit scope of real-xfr.${zone}`).click();
  const editDlg = dialogOf(page, `Edit scope of real-xfr.${zone}`);
  await editDlg.getByLabel("Only ACME challenges").uncheck();
  await button(editDlg, "Save scope").click();
  await page.getByText(`Scope of real-xfr.${zone} updated.`).waitFor();
  await page.getByText("Transfer-eligible").waitFor();

  await button(page, `Rotate real-xfr.${zone}`).click();
  const rotDlg = dialogOf(page, `Rotate TSIG key real-xfr.${zone}`);
  await button(rotDlg, "Rotate secret").click();
  const rotatedDlg = dialogOf(page, `Key real-xfr.${zone} rotated`);
  await rotatedDlg.waitFor();
  const rotatedSecret = await rotatedDlg.locator(".secret code").innerText();
  await button(rotatedDlg, "I have copied it").click();

  // Export succeeds directly under F23 default policy (require_reauth_for_download=false).
  await button(page, `Export real-xfr.${zone}`).click();
  const expDlg = dialogOf(page, `Export TSIG key real-xfr.${zone}`);
  await expDlg.waitFor();
  await expDlg.getByLabel("BIND key configuration stanza").check();
  await button(expDlg, "Export secret").click();
  await expDlg.getByText(/algorithm hmac-sha256;/).waitFor();
  await check(page, "F20 exported TSIG BIND conf");
  await button(expDlg, "I have saved it").click();
  await checkKept(context, page, [mine, temporary, tsigSecret, rotatedSecret], label);

  await button(page, `Delete real-xfr.${zone}`).click();
  await button(dialogOf(page, "Delete TSIG key"), "Delete key").click();
  await page.getByText(`Key real-xfr.${zone} deleted.`).waitFor();

  // Import TSIG via BIND conf with hmac-sha512 and explicit Name filled (verifies algorithm is inferred from stanza).
  await rest(page);
  const tsig512Secret = "QUFB".repeat(22);
  await button(page, "New TSIG key").click();
  const bindDlg = dialogOf(page, "New TSIG key");
  await bindDlg.getByLabel("Zone", { exact: true }).selectOption(zone);
  await bindDlg.getByLabel("Import BIND key stanza").check();
  if ((await bindDlg.getByLabel("Algorithm", { exact: true }).count()) !== 0) {
    fail(`${label}: Algorithm field should be hidden in bind_conf mode`);
  }
  await bindDlg.getByLabel("Name", { exact: true }).fill("real-sha512");
  await bindDlg
    .getByLabel("BIND key configuration")
    .fill(`key "real-sha512.${zone}." { algorithm hmac-sha512; secret "${tsig512Secret}"; };`);
  await button(bindDlg, "Create key").click();
  const created512Dlg = dialogOf(page, `Key real-sha512.${zone} created`);
  await created512Dlg.waitFor();
  await button(created512Dlg, "I have copied it").click();
  const sha512Row = page.getByRole("row", { name: new RegExp(`real-sha512\\.${zone}`) });
  await sha512Row.getByText("hmac-sha512").waitFor();
  await check(page, "F20 TSIG bind_conf hmac-sha512 imported");
  await button(page, `Delete real-sha512.${zone}`).click();
  await button(dialogOf(page, "Delete TSIG key"), "Delete key").click();
  await page.getByText(`Key real-sha512.${zone} deleted.`).waitFor();
  await checkKept(context, page, [mine, temporary, tsig512Secret], label);

  // DNSSEC private key export against real server on a temporary signed primary zone.
  await rest(page);
  const dnssecTestZone = "dnssec-f20.example";
  await ask("POST", "/zones", {
    names: [dnssecTestZone],
    nameservers: ["ns1.invalid."],
    contact: "hostmaster.invalid.",
  });
  await goTo(page, `/zones/${dnssecTestZone}/dnssec`, `${dnssecTestZone} DNSSEC`);
  await button(page, "Turn DNSSEC on").click();
  await button(dialogOf(page, "Turn DNSSEC on"), "Sign the zone").click();
  await page.getByText("Signed, waiting before showing the DS").waitFor();

  const exportDnssecBtn = page.getByRole("button", { name: /^Export private key \d+$/ });
  await exportDnssecBtn.waitFor();
  await exportDnssecBtn.click();
  const dnssecExpDlg = page.getByRole("dialog", {
    name: /^Export DNSSEC private key \d+ \(dnssec-f20\.example\)$/,
  });
  await dnssecExpDlg.waitFor();
  // Select encrypted PKCS#8 PEM explicitly (F23 defaults to plaintext pkcs8_pem).
  await dnssecExpDlg
    .getByLabel("Export format", { exact: true })
    .selectOption("pkcs8_encrypted_pem");
  const exportPass = "real-dnssec-passphrase-123";
  await dnssecExpDlg.getByLabel("Encryption passphrase", { exact: true }).fill(exportPass);
  await dnssecExpDlg.getByLabel("Repeat encryption passphrase", { exact: true }).fill(exportPass);
  await button(dnssecExpDlg, "Export private key").click();
  await dnssecExpDlg.getByText("Copy or download this private key now").waitFor();
  const exportedPem = await dnssecExpDlg.locator(".pem-box code").innerText();
  if (!exportedPem.includes("ENCRYPTED") || exportedPem.length < 100) {
    fail(`${label}: exported DNSSEC key did not return encrypted PKCS#8 PEM`);
  }
  await check(page, "F20 exported DNSSEC private key");
  await button(dnssecExpDlg, "I have saved it").click();
  await checkKept(context, page, [mine, temporary, exportPass, exportedPem], label);
  const tempZone = await ask("GET", `/zones/${dnssecTestZone}`);
  await ask("DELETE", `/zones/${dnssecTestZone}`, undefined, tempZone.version);

  // Server TLS & ACME: generate real CSR on server and cancel it cleanly.
  await rest(page);
  await goTo(page, "/keys/tls", "Server TLS & ACME");
  await check(page, "F20 Server TLS & ACME");
  await page.getByLabel("Common name (CN)").fill("ns1.example.net");
  await button(page, "Generate CSR").click();
  await page.getByText("Pending CSR awaiting signed certificate").waitFor();
  await check(page, "F20 real server pending CSR");
  await button(page, "Cancel pending CSR").click();
  await button(dialogOf(page, "Cancel pending CSR"), "Cancel CSR").click();
  await page.getByText("Pending CSR cancelled and private key removed.").waitFor();

  // System Keys: generate 32-byte secret and rotate master.key (always requires reauth: test wrong + valid password).
  await rest(page);
  await goTo(page, "/keys/system", "System Keys");
  await check(page, "F20 System Keys");
  await button(page, "Generate secret").click();
  const genDlg = dialogOf(page, "Generated 32-byte secret");
  await genDlg.waitFor();
  const generatedHex = await genDlg.locator(".secret code").first().innerText();
  await check(page, "F20 generated system secret");
  await button(genDlg, "I have copied it").click();
  await checkKept(context, page, [mine, temporary, generatedHex], label);

  await button(page, "Rotate master key").click();
  const reauthDlg = dialogOf(page, "Confirm your password");
  await reauthDlg.getByLabel("Current password").fill("wrong-password");
  await button(reauthDlg, "Confirm password").click();
  await reauthDlg.getByText("The current password is wrong.").waitFor();
  await check(page, "F20 reauth wrong password");
  await reauthDlg.getByLabel("Current password").fill(mine);
  await button(reauthDlg, "Confirm password").click();
  const rotMasterDlg = dialogOf(page, "Rotate master key");
  await rotMasterDlg
    .getByLabel(
      "I understand this atomically re-encrypts all secrets on this node under the new master key",
    )
    .check();
  await rotMasterDlg.getByLabel("Force rotation without recent backup").check();
  await button(rotMasterDlg, "Rotate master key").click();
  await page.getByText(/Master key rotated \(new fingerprint [0-9a-f]{16}\)\./).waitFor();
  await check(page, "F20 master key rotated");

  // AccountPage opt-in token scopes against real server (including F23 download_zone_certificates).
  await rest(page);
  await goTo(page, "/account", "Your account");
  await button(page, "New token").click();
  const tokDlg = dialogOf(page, "New API token");
  await tokDlg.getByLabel("Name", { exact: true }).fill("real-key-ops");
  await tokDlg.getByLabel("Role").selectOption("administrator");
  await tokDlg.getByLabel("All of yours").check();
  await tokDlg.getByLabel("Manage private keys (manage_keys)").check();
  await tokDlg.getByLabel("Export private keys (export_private_keys)").check();
  await tokDlg.getByLabel("Download zone certificates (download_zone_certificates)").check();
  await button(tokDlg, "Create token").click();
  await button(dialogOf(page, "Token real-key-ops created"), "I have copied it").click();
  await page.getByText("Manage keys").waitFor();
  await page.getByText("Export private keys").waitFor();
  await page.getByText("Download zone certificates").waitFor();
  await check(page, "F20 opt-in key token created");
  await button(page, "Revoke real-key-ops").click();
  await button(dialogOf(page, "Revoke token"), "Revoke token").click();
  await page.getByText("Token real-key-ops revoked.").waitFor();

  // Least-privilege viewer token for F23 certificate pulling with explicit certificate allowlist.
  await button(page, "New token").click();
  const certTokDlg = dialogOf(page, "New API token");
  await certTokDlg.getByLabel("Name", { exact: true }).fill("real-cert-pull");
  await certTokDlg.getByLabel("Role").selectOption("viewer");
  await certTokDlg.getByLabel("Zone names").fill(zone);
  await certTokDlg.getByLabel("Download zone certificates (download_zone_certificates)").check();
  await certTokDlg.getByLabel("Allowed certificates (optional)").fill("default");
  await button(certTokDlg, "Create token").click();
  await button(dialogOf(page, "Token real-cert-pull created"), "I have copied it").click();
  await page.getByText("Download zone certificates").waitFor();
  await check(page, "F23 least-privilege cert pull token created");
  await button(page, "Revoke real-cert-pull").click();
  await button(dialogOf(page, "Revoke token"), "Revoke token").click();
  await page.getByText("Token real-cert-pull revoked.").waitFor();
}

/** F23 Zone Certificates and PQC Managed Keys vault against the real Go server. */
async function f23RealFlow({ context, page, check, label, mine, temporary }) {
  await rest(page);
  await goTo(page, "/keys/zone-certificates", "Zone Certificates");
  await check(page, "F23 real Zone Certificates inventory");

  // Managed Keys vault: generate ML-DSA-65 key, edit policy, rotate to ML-DSA-87, CSR, plaintext PQC download, delete.
  await rest(page);
  await goTo(page, "/keys/managed", "Managed Keys");
  await check(page, "F23 real Managed Keys vault");
  await button(page, "New managed key").click();
  const newDlg = dialogOf(page, "New managed key");
  await newDlg.getByLabel("Zone", { exact: true }).selectOption(zone);
  await newDlg.getByLabel("Key ID", { exact: true }).fill("real-pqc-key");
  await newDlg.getByLabel("Algorithm", { exact: true }).selectOption("ml-dsa-65");
  await newDlg.getByLabel("Description (optional)", { exact: true }).fill("Real Chrome PQC test");
  await button(newDlg, "Generate key").click();
  await page.getByText("Managed key real-pqc-key created.").waitFor();

  // Error flow 1 on Managed Keys: duplicate key ID returns 409 name_in_use from the real Go server.
  await button(page, "New managed key").click();
  const dupKeyDlg = dialogOf(page, "New managed key");
  await dupKeyDlg.getByLabel("Zone", { exact: true }).selectOption(zone);
  await dupKeyDlg.getByLabel("Key ID", { exact: true }).fill("real-pqc-key");
  await button(dupKeyDlg, "Generate key").click();
  await dupKeyDlg.getByText("Could not create managed key").waitFor();
  await check(page, "F23 real duplicate managed key error");
  await button(dupKeyDlg, "Cancel").click();

  await button(page, `Manage key real-pqc-key of ${zone}`).click();
  const detailDlg = page.getByRole("dialog", { name: /^Managed key real-pqc-key/ });
  await detailDlg.waitFor();
  await detailDlg
    .getByLabel("Rotate key version automatically on renewal (rotate_on_renew)")
    .check();
  await button(detailDlg, "Save key policy").click();
  await page.getByText("Settings for real-pqc-key saved.").waitFor();

  await button(detailDlg, "Rotate key version").click();
  const rotDlg = dialogOf(page, "Rotate real-pqc-key");
  await rotDlg.getByLabel("Algorithm for new version", { exact: true }).selectOption("ml-dsa-87");
  await button(rotDlg, "Rotate key").click();
  await page.getByText("Rotated real-pqc-key to v2.").waitFor();

  await button(detailDlg, "Generate PKCS#10 CSR").click();
  const csrDlg = dialogOf(page, "Generate PKCS#10 CSR (real-pqc-key)");
  await csrDlg.getByLabel("Common Name (CN)", { exact: true }).fill(`edge.${zone}`);
  await button(csrDlg, "Generate CSR").click();
  await csrDlg.getByText(/BEGIN CERTIFICATE REQUEST/).waitFor();
  await check(page, "F23 real PQC PKCS#10 CSR");
  await button(csrDlg, "Done").click();

  await button(detailDlg, "Download private key version 1").click();
  const expDlg = dialogOf(page, "Download private key real-pqc-key v1");
  // Error flow 2 on Managed Keys: short export passphrase (< 12 chars) is rejected before download.
  await expDlg.getByLabel("Export format", { exact: true }).selectOption("pkcs8_encrypted_pem");
  await expDlg.getByLabel("Encryption passphrase", { exact: true }).fill("short");
  await button(expDlg, "Download private key").click();
  await expDlg.getByText("Enter a passphrase of at least 12 characters.").waitFor();
  await check(page, "F23 real short export passphrase error");
  await expDlg.getByLabel("Export format", { exact: true }).selectOption("pkcs8_pem");
  await expDlg.getByLabel("PQC PKCS#8 encoding", { exact: true }).selectOption("seed");
  await button(expDlg, "Download private key").click();
  await expDlg.getByText("Private key material").waitFor();
  const pqcPem = await expDlg.locator(".pem-box code").innerText();
  if (!pqcPem.includes("BEGIN PRIVATE KEY")) {
    fail(`${label}: real PQC key export did not return plaintext PKCS#8 PEM`);
  }
  await check(page, "F23 real PQC private key export");
  await button(expDlg, "I have saved it").click();
  await checkKept(context, page, [mine, temporary, pqcPem], label);

  await button(detailDlg, "Delete key").click();
  await button(dialogOf(page, "Delete managed key"), "Delete key").click();
  await page.getByText("Managed key real-pqc-key deleted.").waitFor();

  // Zone Certificate tab on real server + error flow 3: invalid manual certificate PEM (422).
  await rest(page);
  await goTo(page, `/zones/${zone}/certificate`, `${zone} Certificate`);
  await check(page, "F23 real Zone Certificate tab");
  await button(page, "Upload manual certificate").click();
  const uploadDlg = dialogOf(page, "Upload manual certificate");
  await uploadDlg.getByLabel("Certificate chain (PEM)").fill("not-a-valid-pem-certificate");
  await button(uploadDlg, "Upload certificate").click();
  await uploadDlg.locator(".field-error").waitFor();
  await check(page, "F23 real invalid manual cert PEM error");
  await button(uploadDlg, "Cancel").click();
}

/** F21 $GENERATE tab, Live Preview 5+5, 412 conflict resync, IP/FQDN simulator + 1-click override, compact banner, and BIND generate_mode against the real Go server. */
async function generateRealFlow({ page, ask, check }) {
  const revZone = "0.18.198.in-addr.arpa";
  await rest(page);
  await goTo(page, `/zones/${revZone}/generate`, `${revZone} Generate ($GENERATE)`);
  await check(page, "F21 empty generate rules");

  // Error flow 1: invalid raw BIND directive (422).
  await button(page, "New rule").click();
  const dlg = dialogOf(page, "New $GENERATE rule");
  await dlg.getByLabel("Use raw BIND $GENERATE directive").check();
  await dlg.getByLabel("BIND $GENERATE directive", { exact: true }).fill("invalid-directive");
  await button(dlg, "Create rule").click();
  await dlg.locator(".field-error").waitFor();
  await check(page, "F21 invalid directive error");

  // Main flow: structured BIND range with Auto-link to example.net + Live Preview 5+5 on both zones.
  await dlg.getByLabel("Use raw BIND $GENERATE directive").uncheck();
  await dlg.getByLabel("Start", { exact: true }).fill("1");
  await dlg.getByLabel("Stop", { exact: true }).fill("254");
  await dlg.getByLabel("Owner template (LHS)", { exact: true }).fill("$");
  await dlg.getByLabel("RDATA template (RHS)", { exact: true }).fill(`host-$.${zone}.`);
  await dlg.getByLabel("Auto-link forward/reverse zone").check();
  await dlg.getByLabel("Linked zone", { exact: true }).selectOption(zone);
  await button(dlg, "Preview samples").click();
  await dlg.getByText(/254 entries/).waitFor();
  await dlg.getByRole("table", { name: `Primary zone (${revZone})` }).waitFor();
  await dlg.getByRole("table", { name: `Paired zone (${zone})` }).waitFor();
  await check(page, "F21 live preview 5+5 both sides");

  await button(dlg, "Create rule").click();
  await page.getByText("$GENERATE rule created (254 entries).").waitFor();
  await page.getByText(/\$GENERATE 1-254 \$ 3600 IN PTR host-\$\.example\.net\./).waitFor();
  await check(page, "F21 rule created");

  // Verify inherited paired rule on example.net.
  await rest(page);
  await goTo(page, `/zones/${zone}/generate`, `${zone} Generate ($GENERATE)`);
  await page.getByText("Inherited pair").waitFor();
  await page.getByRole("link", { name: revZone, exact: true }).waitFor();
  await check(page, "F21 inherited paired rule on forward zone");

  // Return to reverse zone: real 412 conflict on PUT /generate/{id}, recovered with Read what is there now.
  await rest(page);
  await goTo(page, `/zones/${revZone}/generate`, `${revZone} Generate ($GENERATE)`);
  const { items: genItems } = await ask("GET", `/zones/${revZone}/generate`);
  const rule = genItems[0];
  await button(page, `Edit generate rule ${rule.id}`).click();
  const editDlg = dialogOf(page, `Edit $GENERATE rule ${rule.id}`);
  await editDlg.getByLabel("Comment", { exact: true }).fill("Updated by browser");
  await ask(
    "PUT",
    `/zones/${revZone}/generate/${rule.id}`,
    {
      mode: "range",
      start: 1,
      stop: 254,
      step: 1,
      lhs: "$",
      ttl: 3600,
      type: "PTR",
      rhs: `host-$.${zone}.`,
      linked_pair: true,
      linked_zone: zone,
      priority: 5,
      comment: "Concurrent edit",
    },
    rule.version,
  );
  await button(editDlg, "Save rule").click();
  await editDlg.getByText("Could not save the rule").waitFor();
  await editDlg.getByText("Current directive").waitFor();
  await check(page, "F21 real 412 edit conflict");
  await button(editDlg, "Read what is there now").click();
  await button(editDlg, "Save rule").click();
  await page.getByText("$GENERATE rule saved.").waitFor();

  // Quick simulator -> 1-click Create explicit override -> RecordsPage banner + override save -> re-test.
  await rest(page);
  await page.getByLabel("IP address or FQDN", { exact: true }).fill("198.18.0.42");
  await button(page, "Test").click();
  const sim = page.getByRole("region", { name: "Simulation result" });
  await sim.getByText("$GENERATE").first().waitFor();
  await sim.getByText(`host-42.${zone}.`).first().waitFor();
  await sim.getByText("Paired zone:").waitFor();
  await check(page, "F21 simulator synthesized result");

  await button(sim, "Create explicit override").click();
  const recDlg = dialogOf(page, "Override 42 PTR locally");
  await recDlg.getByLabel("Name", { exact: true }).fill(`mail.${zone}.`);
  await button(recDlg, "Add to pending changes").click();
  await button(page, "Save changes").click();
  await page.getByText("1 change saved.").waitFor();
  await page.getByText("1 dynamic $GENERATE rule is active").waitFor();
  await check(page, "F21 compact banner on RecordsPage");

  await page.getByRole("link", { name: "Manage $GENERATE rules" }).click();
  await page
    .getByRole("heading", { level: 1, name: `${revZone} Generate ($GENERATE)`, exact: true })
    .waitFor();
  await settle(page);
  await page.getByLabel("IP address or FQDN", { exact: true }).fill("198.18.0.42");
  await button(page, "Test").click();
  await page
    .getByRole("region", { name: "Simulation result" })
    .getByText("Explicit override")
    .waitFor();
  await check(page, "F21 simulator explicit override");

  // Clean up test rule so subsequent flows start clean.
  await button(page, `Delete generate rule ${rule.id}`).click();
  await button(dialogOf(page, "Delete $GENERATE rule"), "Delete rule").click();
  await page.getByText("$GENERATE rule deleted.").waitFor();
}

/** F22 configurable pagination + All mode, lazy WAI-ARIA Domain Tree (/tree), global header search, /search (including 422 invalid_regex), and deep-link highlight against the real Go server. */
async function navigationRealFlow({ page, check, label }) {
  await rest(page);
  await goTo(page, "/zones", "Zones");
  await page.getByLabel("Items per page").selectOption("25");
  await page.getByText(/Showing 1–\d+ of \d+ zones\./).waitFor();
  await page.getByLabel("Items per page").selectOption("all");
  await page.getByText(/Showing all \d+ zones\./).waitFor();
  await check(page, "F22 real zones All mode");

  // Verify only allowlisted display preference key is in localStorage (no tokens or zone data).
  const storedKeys = await page.evaluate(() => Object.keys(localStorage));
  if (storedKeys.join(",") !== "udns.perPage.zones") {
    fail(`${label}: unexpected localStorage keys after per_page change: ${storedKeys.join(",")}`);
  }

  // Switch to Domain Tree (/tree) via List | Tree toggle and lazily expand .net -> example.net.
  await rest(page);
  await button(page, "Tree").click();
  await page.getByRole("heading", { level: 1, name: "Domain tree", exact: true }).waitFor();
  await settle(page);
  const tree = page.getByRole("tree", { name: "Domain tree" });
  await tree.getByRole("treeitem", { name: /^\.net\b/ }).click();
  await tree
    .getByRole("treeitem", { name: new RegExp(`^${zone.replaceAll(".", "\\.")}\\b`) })
    .click();
  await tree.getByRole("treeitem", { name: /^www\b/ }).waitFor();
  await check(page, "F22 real domain tree");

  // Global header search shortcut "/" -> instant dropdown -> /search.
  await rest(page);
  await page.evaluate(() => document.activeElement?.blur());
  await page.keyboard.press("/");
  const globalInput = page.getByLabel("Search all records (shortcut / or Ctrl+K)");
  await globalInput.fill(`www.${zone}`);
  const dropdown = page.getByRole("region", { name: "Quick search results" });
  await dropdown.getByRole("link", { name: /View all/ }).waitFor();
  await check(page, "F22 real header search suggestions");
  await dropdown.getByRole("link", { name: /View all/ }).click();
  await page.getByRole("heading", { level: 1, name: "Search records", exact: true }).waitFor();
  await settle(page);

  // Error flow: real Go server refuses PCRE lookahead regex with 422 invalid_regex.
  await rest(page);
  await page.getByLabel("Match mode").selectOption("regex");
  await page.getByLabel("Query").fill("(?=bad)");
  await button(page, "Search").click();
  await page.getByText("Invalid regular expression").waitFor();
  await check(page, "F22 real search 422 invalid_regex");

  // Main flow: exact FQDN search -> click result -> deep-link highlight on RecordsPage.
  await rest(page);
  await page.getByLabel("Match mode").selectOption("exact");
  await page.getByLabel("Query").fill(`www.${zone}`);
  await button(page, "Search").click();
  const resTable = page.getByRole("table", { name: "Search results" });
  await resTable
    .getByRole("link", { name: `www.${zone}` })
    .first()
    .click();
  await page.getByRole("heading", { level: 1, name: `${zone} Records`, exact: true }).waitFor();
  await settle(page);
  await page.getByText(/Highlighted record:/).waitFor();
  await check(page, "F22 real deep-link highlight");
  await button(page, "Clear highlight").click();

  // Reset UI preferences so subsequent flows observe default /zones behavior.
  await page.evaluate(() => localStorage.clear());
}

/** Runs the whole flow in a server of its own. */
export async function realFlow(browser, prepared, theme, width) {
  const label = `real server (${theme}, ${width}px)`;
  let inspected = 0;
  const check = async (page, state, options = {}) => {
    inspected++;
    await inspect(page, `${label}, ${state}`, { simulated: false, ...options });
  };
  const product = await prepared.start();
  const contexts = [
    await newContext(browser, theme, width),
    await newContext(browser, theme, width),
  ];
  const temporary = "a temporary phrase";
  const common = { base: product.url, product, check, label, temporary };
  const admin = { ...common, context: contexts[0], mine: "a long phrase of mine" };
  const other = { ...common, context: contexts[1], mine: "another long phrase" };
  try {
    Object.assign(admin, await administrator(admin));
    await twoAdministrators(admin);
    await recordsAndDryRun(admin);
    await undoneWhileSaving(admin);
    await oneSaveAfterAnother(admin);
    await savedWithoutSession(admin);
    await dnssecFlow(admin);
    await tsigKeysFlow(admin);
    await viewsFlow(admin);
    await recordGroupsFlow(admin);
    await tenantsRealFlow(admin);
    await keysRealFlow(admin);
    await f23RealFlow(admin);
    await generateRealFlow(admin);
    await navigationRealFlow(admin);
    await serversFlow(admin);
    await historyAndRestore(admin);
    await logsAndQueryLoggingFlow(admin);
    other.page = await newcomer(other);
    await roleMatrixReal(other, admin);
    await twoTabs({
      browser,
      theme,
      width,
      base: product.url,
      check,
      label,
      mine: admin.mine,
      grace: other.mine,
    });
    await lostRole(other, admin);
    await goTo(other.page, "/account", "Your account");
    await endedSession(other);
    await queryLogUnavailableFlow(admin);
    await expiredSession(admin);
    console.log(`ok ${label}: ${inspected} states inspected`);
  } catch (error) {
    fail(`${label}: ${error instanceof Error ? error.message : String(error)}`);
  } finally {
    for (const context of contexts) await context.close();
    await product.stop();
  }
}
