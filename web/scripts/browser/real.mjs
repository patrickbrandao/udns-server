// The interface that the server delivers, with a real server behind it: who signs in, the
// accounts, what they reach and their tokens, two administrators in the same account, what is
// undone while it is being saved, what is saved right after another save or with a session that
// ended, and who loses the role in a zone. The simulated data has everything else.
import { checkTabOrder, fail, goTo, inspect, newContext, open, settle } from "./harness.mjs";
import { first } from "./server.mjs";

const zone = "example.net";

const button = (scope, name) => scope.getByRole("button", { name, exact: true });
const dialogOf = (page, name) => page.getByRole("dialog", { name, exact: true });

/** The answers that are errors, and that this flow asks for. */
const refusals = [
  "401 GET /api/v1/me",
  "401 POST /api/v1/session",
  "409 POST /api/v1/users",
  "404 PUT /api/v1/users/grace/permissions/nothing.example",
  // Somebody else changed it first.
  "412 PATCH /api/v1/users/grace",
  `412 PUT /api/v1/users/grace/permissions/${zone}`,
  // While the server restarts, and after it, for who had a session.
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
    return refusals.includes(`${response.status()} ${response.request().method()} ${pathname}`);
  });
}

async function signIn(page, username, password) {
  await page.getByLabel("User name").fill(username);
  await page.getByLabel("Password").fill(password);
  await button(page, "Sign in").click();
}

/** The first page of an account whose password somebody else chose. */
async function changePassword(page, current, next) {
  await page.getByRole("heading", { level: 1, name: "Change password" }).waitFor();
  await page.getByLabel("Current password").fill(current);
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

/** Creates the zone. Its own screens have another test. */
async function createZone(ask) {
  await ask("POST", "/zones", {
    names: [zone],
    nameservers: ["ns1.invalid."],
    contact: "hostmaster.invalid.",
  });
}

/** The status of the answer to a client with this token. */
async function askWith(base, token) {
  const response = await fetch(`${base}/api/v1/status`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  await response.arrayBuffer();
  return response.status;
}

/** Everything that the administrator does, until somebody else has an account. */
async function administrator({ context, base, check, label, mine, temporary }) {
  const page = await openReal(context, base, "/", label);
  await page.getByRole("heading", { level: 1, name: "Sign in", exact: true }).waitFor();
  await signIn(page, first.username, "another phrase");
  await page.getByRole("alert").waitFor();
  await check(page, "sign-in refused");
  await signIn(page, first.username, first.password);
  await changePassword(page, first.password, mine);
  await checkKept(context, page, [mine, first.password], label);

  const ask = await elsewhere(base, first.username, mine);
  await createZone(ask);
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

/** Only the TTL, right after the address was saved: the row and the form have the new address. */
async function oneSaveAfterAnother({ page, ask, label }) {
  await ask("POST", `/zones/${zone}/batches`, {
    changes: [
      { op: "put", name: "www", type: "A", version: null, ttl: 300, records: ["192.0.2.1"] },
    ],
  });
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
    await endSession(base, context);
    const review = dialogOf(page, "Review pending changes");
    if (from === "review") {
      await button(page, "Review").click();
      await button(review, "Save 1 change").click();
    } else await button(page, "Save changes").click();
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
    await undoneWhileSaving(admin);
    await oneSaveAfterAnother(admin);
    await savedWithoutSession(admin);
    other.page = await newcomer(other);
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
    await expiredSession(admin);
    console.log(`ok ${label}: ${inspected} states inspected`);
  } catch (error) {
    fail(`${label}: ${error instanceof Error ? error.message : String(error)}`);
  } finally {
    for (const context of contexts) await context.close();
    await product.stop();
  }
}
