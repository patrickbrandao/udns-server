// The interface that the server delivers, with a real server behind it: who signs in, the
// accounts, what they reach and their tokens. The simulated data has everything else.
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
  // While the server restarts, and after it, for who had a session.
  "502 GET /api/v1/status",
  "401 GET /api/v1/status",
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

/** Creates the zone with the session of the page. Its own screens have another test. */
async function createZone(page) {
  const status = await page.evaluate(async (name) => {
    const body = { names: [name], nameservers: ["ns1.invalid."], contact: "hostmaster.invalid." };
    const headers = { "Content-Type": "application/json", "X-UDNS-Request": "web" };
    const request = { method: "POST", headers, body: JSON.stringify(body) };
    return (await fetch("/api/v1/zones", request)).status;
  }, zone);
  if (status !== 201) throw new Error(`the creation of the zone answers ${status}`);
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

  await createZone(page);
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
  return page;
}

/** What the new account does: its own password, and a token that is used and then revoked. */
async function newcomer({ context, base, check, label, mine, temporary }) {
  const page = await openReal(context, base, "/account", label);
  await signIn(page, "grace", temporary);
  await page.getByRole("heading", { level: 1, name: "Change password" }).waitFor();
  await check(page, "password that has to change");
  await page.getByLabel("Current password").fill(temporary);
  await page.getByLabel("New password", { exact: true }).fill(mine);
  await page.getByLabel("Repeat the new password").fill(mine);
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

/** Runs the whole flow in a server of its own. */
export async function realFlow(browser, prepared, theme, width) {
  const label = `real server (${theme}, ${width}px)`;
  let inspected = 0;
  const check = async (page, state) => {
    inspected++;
    await inspect(page, `${label}, ${state}`, { simulated: false });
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
    admin.page = await administrator(admin);
    other.page = await newcomer(other);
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
