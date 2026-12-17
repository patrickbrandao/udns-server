// Browser test of the web interface (specs/011).
//
// Serves the interface as the server does (scripts/serve) and, in Google Chrome, with a
// disposable profile, goes through it twice. First the one that the server delivers (web/dist),
// with a real udns-server behind it (browser/real.mjs): the first access, an account with a
// permission in a zone, a token created, used and revoked, and a session that ends. Then the one
// with simulated data, where every screen works:
//   - opens every address of src/routes.tsx as an administrator, an editor, a reader and an
//     editor in a zone that they only read, in the light and dark themes and at 1280 and 360
//     pixels of width, and goes through the page with the Tab key;
//   - opens every address with nobody signed in, which asks to sign in and shows nothing else;
//   - follows the main flow of each screen and at least one error (browser/flows.mjs);
//   - edits and saves records using only the keyboard.
// It fails on:
//   - any content security policy violation, console error or request to another origin;
//   - any accessibility violation found by axe-core, including color contrast (WCAG AA);
//   - horizontal scrolling;
//   - notices and pending changes that leave the screen with room for them, or stay without it;
//   - a control that Tab does not reach, that does not show its focus or that is covered;
//   - an address, a person or a control without a rule in browser/screens.mjs, an action that
//     is missing or one on the screen that the API would refuse to the account;
//   - a page without the notice that the data is simulated, also after scrolling, or with it
//     when the data is of a real server;
//   - a time without UTC beside it, or a control smaller than 24 by 24 pixels.
//
// Needs Go, the two interfaces built (npm run test:browser does it) and Google Chrome. Set CHROME_PATH to use
// another Chrome or Chromium executable. An argument runs only the flows with that text in
// the name: node scripts/browser-test.mjs dnssec. The one of the real server is "real server".
// CPU_THROTTLE=6 makes the pages run six times slower, as on a busy machine.
import { chromium } from "playwright-core";
import { flows, runFlow } from "./browser/flows.mjs";
import {
  checkTabOrder,
  controls,
  fail,
  failureCount,
  goTo,
  inspect,
  newContext,
  open,
  openAs,
  password,
  patience,
  startServer,
} from "./browser/harness.mjs";
import { realFlow } from "./browser/real.mjs";
import { readRoutes } from "./browser/routes.mjs";
import { addressOf, groupsOf, people, visits } from "./browser/screens.mjs";
import { prepareProduct } from "./browser/server.mjs";

const themes = ["light", "dark"];
const widths = [1280, 360];

/** Compares what the page offers with the rule of the person who opened it. */
async function checkControls(page, can, label) {
  const found = new Set();
  for (const name of await controls(page)) {
    const groups = groupsOf(name);
    if (groups === undefined) fail(`${label}: "${name}" has no rule in browser/screens.mjs`);
    for (const group of groups ?? []) {
      if (!can.includes(group)) fail(`${label}: shows "${name}", which the API would refuse`);
      found.add(group);
    }
  }
  for (const group of can) {
    if (!found.has(group)) fail(`${label}: does not offer "${group}"`);
  }
}

/** Opens every address as one person, one after the other, in the same session. */
async function checkScreens(browser, base, routes, name, theme, width) {
  const context = await newContext(browser, theme, width);
  const { account } = people[name];
  const page = await openAs(context, base, account, "/zones", `${name} (${theme}, ${width}px)`);
  for (const { path, heading, can, refused } of visits(name, routes)) {
    const label = `${path} as ${name} (${theme}, ${width}px)`;
    await goTo(page, path, heading).catch(async () => {
      const h1 = await page.locator("h1").allInnerTexts();
      fail(`${label}: heading is "${h1.join(", ")}", want "${heading}"`);
    });
    await checkControls(page, can, label);
    if (refused) {
      console.log(`ok ${label}: page not found`);
      continue;
    }
    const contrast = await inspect(page, label);
    // The order of focus does not depend on the theme.
    const reached = theme === "light" ? await checkTabOrder(page, label) : null;
    console.log(
      `ok ${label}: contrast AA on ${contrast} elements` +
        (reached === null ? "" : `, ${reached} controls reached with Tab`),
    );
  }
  await context.close();
}

/** The sign-in page, which has no session to keep. */
async function checkSignIn(browser, base, theme, width) {
  const label = `/login (${theme}, ${width}px)`;
  const context = await newContext(browser, theme, width);
  const page = await open(context, `${base}/login`, label);
  await page.getByRole("heading", { level: 1, name: "Sign in" }).waitFor();
  await inspect(page, label);
  await checkTabOrder(page, label);
  console.log(`ok ${label}`);
  await context.close();
}

/**
 * With nobody signed in every address shows the sign-in page, and nothing of the page that is
 * there: not even for a moment in which something of it could be pressed.
 */
async function checkNobody(browser, base, routes, width) {
  const context = await newContext(browser, "light", width);
  for (const route of routes) {
    const path = addressOf(route, "example.net");
    const label = `${path} with nobody signed in (${width}px)`;
    const page = await open(context, base + path, label);
    const title = page.getByRole("heading", { level: 1, name: "Sign in", exact: true });
    const found = await title.waitFor().then(
      () => true,
      () => false,
    );
    const at = new URL(page.url()).pathname;
    const names = await controls(page);
    if (!found || at !== "/login") fail(`${label}: ends in ${at}, without the sign-in page`);
    else if (names.join() !== "Sign in") fail(`${label}: shows "${names.join('", "')}"`);
    else console.log(`ok ${label}: asks to sign in`);
    await page.close();
  }
  await context.close();
}

/** Negative control: an action that is new here has to say whose it is. */
function checkRules() {
  const known = ["delete", "export", "purge-all", "Purge", "Sign in as admin"].filter(
    (name) => groupsOf(name) !== undefined,
  );
  if (known.length > 0) fail(`control: "${known.join('", "')}" should have no rule`);
  else console.log("ok control: an action without a rule is noticed");
}

/** Signs in, opens a zone, edits a record, saves it and leaves without touching the mouse. */
async function checkKeyboard(browser, base, width) {
  const label = `keyboard (${width}px)`;
  const context = await newContext(browser, "light", width);
  const page = await open(context, `${base}/`, label);
  const focused = () =>
    page.evaluate(() => {
      const el = document.activeElement;
      return (el?.getAttribute("aria-label") ?? el?.innerText ?? "").replace(/\s+/g, " ").trim();
    });
  const expectFocus = async (want, when) => {
    const found = await page
      .waitForFunction(
        (text) => {
          const el = document.activeElement;
          const name = el?.getAttribute("aria-label") ?? el?.innerText ?? "";
          return name.replace(/\s+/g, " ").trim() === text;
        },
        want,
        { timeout: patience },
      )
      .catch(() => null);
    if (found === null) fail(`${label}: ${when}, focus is on "${await focused()}", want "${want}"`);
  };
  const tabTo = async (want) => {
    for (let i = 0; i < 250; i++) {
      await page.keyboard.press("Tab");
      if ((await focused()) === want) return;
    }
    throw new Error(`${label}: Tab never reaches "${want}"`);
  };

  // The sign-in page gives focus to the first field.
  await page.waitForFunction(() => document.activeElement?.getAttribute("name") === "username");
  await page.keyboard.type("editor");
  await page.keyboard.press("Tab");
  await page.keyboard.type(password);
  await page.keyboard.press("Enter");
  await expectFocus("Zones", "after the sign-in");

  await page.keyboard.press("Shift+Tab");
  await page.evaluate(() => document.activeElement?.blur());
  await page.locator(".skip-link").focus();
  await page.keyboard.press("Enter");
  const inMain = await page.evaluate(() =>
    document.getElementById("main")?.contains(document.activeElement),
  );
  if (!inMain) fail(`${label}: the skip link does not move focus to the content`);

  await page.getByRole("link", { name: "example.net", exact: true }).waitFor();
  await tabTo("example.net");
  await page.keyboard.press("Enter");
  await expectFocus("example.net Records", "after opening the zone");

  await page.getByRole("button", { name: "Edit www AAAA", exact: true }).waitFor();
  await tabTo("Edit www AAAA");
  await page.keyboard.press("Enter");
  const dialog = page.getByRole("dialog", { name: "Edit www AAAA" });
  await dialog.waitFor();
  await page.keyboard.press("Escape");
  await dialog.waitFor({ state: "detached" });
  await expectFocus("Edit www AAAA", "after Escape in the dialog");
  await page.keyboard.press("Enter");
  await dialog.waitFor();
  const inField = await page.evaluate(() => document.activeElement?.tagName);
  if (inField !== "INPUT") fail(`${label}: the dialog does not give focus to its first field`);
  await page.keyboard.press("ControlOrMeta+a");
  await page.keyboard.type("600");
  await page.keyboard.press("Enter");
  await dialog.waitFor({ state: "detached" });
  await expectFocus("Edit www AAAA", "after adding the change");
  await tabTo("Save changes");
  await page.keyboard.press("Enter");
  await page.getByText("1 change saved.").waitFor();
  await page.getByRole("region", { name: "Pending changes" }).waitFor({ state: "detached" });
  await expectFocus("example.net Records", "after saving");
  console.log(`ok ${label}: sign-in, zone, edit, Escape and save`);
  await context.close();
}

/**
 * On a busy machine frames take long to come, and react-aria gives the focus back in one of
 * them. Here each one takes 300 ms more: nobody else may take the focus meanwhile.
 */
async function checkLateFrames(browser, base) {
  const label = "dialog with late frames";
  const context = await newContext(browser, "light", 1280);
  const page = await openAs(context, base, "editor", "/zones/example.net", label);
  const edit = page.getByRole("button", { name: "Edit www AAAA", exact: true });
  await edit.click();
  await page.getByRole("dialog", { name: "Edit www AAAA" }).waitFor();
  await page.evaluate(() => {
    const draw = requestAnimationFrame;
    window.requestAnimationFrame = (callback) => draw(() => setTimeout(() => draw(callback), 300));
    window.__focused = [];
    document.addEventListener("focusin", ({ target }) =>
      window.__focused.push(target.getAttribute("aria-label") ?? target.textContent),
    );
  });
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => document.activeElement !== document.body);
  const focused = await page.evaluate(() => window.__focused.join(", "));
  if (focused !== "Edit www AAAA") fail(`${label}: focus went to "${focused}"`);
  else console.log(`ok ${label}: focus goes straight back to what opened it`);
  await context.close();
}

/** Negative control: a <style> without the nonce must be blocked and reported. */
async function checkPolicyEnforced(browser, base) {
  const context = await browser.newContext();
  const page = await context.newPage();
  await page.goto(`${base}/`, { timeout: patience });
  const blocked = await page.evaluate(
    (patience) =>
      new Promise((resolve) => {
        document.addEventListener("securitypolicyviolation", () => resolve(true), { once: true });
        const style = document.createElement("style");
        style.textContent = "body { color: red; }";
        document.head.append(style);
        setTimeout(() => resolve(false), patience);
      }),
    patience,
  );
  if (!blocked) fail("control: a <style> without the nonce was not blocked");
  else console.log("ok control: a <style> without the nonce is blocked");
  await context.close();
}

/** Runs the tasks, a few at a time. One that fails does not stop the others. */
async function runAll(tasks, limit = 4) {
  const worker = async () => {
    for (let task = tasks.shift(); task !== undefined; task = tasks.shift()) {
      try {
        await task();
      } catch (error) {
        fail(error instanceof Error ? error.message : String(error));
      }
    }
  };
  await Promise.all(Array.from({ length: limit }, worker));
}

const only = process.argv[2]?.toLowerCase();
// Where vite.config.ts writes the interface with simulated data.
const server = await startServer(["-dir", "node_modules/.cache/simulated"]);
let browser;
let product;
try {
  browser = await chromium.launch(
    process.env.CHROME_PATH ? { executablePath: process.env.CHROME_PATH } : { channel: "chrome" },
  );
  console.log(`Chrome ${browser.version()}, server ${server.url}`);
  const tasks = [];
  if (only === undefined) {
    const routes = await readRoutes();
    for (const theme of themes) {
      for (const width of widths) {
        tasks.push(() => checkSignIn(browser, server.url, theme, width));
        for (const name of Object.keys(people)) {
          tasks.push(() => checkScreens(browser, server.url, routes, name, theme, width));
        }
      }
    }
    for (const width of widths) {
      tasks.push(() => checkNobody(browser, server.url, routes, width));
      tasks.push(() => checkKeyboard(browser, server.url, width));
    }
    tasks.push(checkRules);
    tasks.push(() => checkLateFrames(browser, server.url));
    tasks.push(() => checkPolicyEnforced(browser, server.url));
  }
  for (const name of Object.keys(flows)) {
    if (only !== undefined && !name.toLowerCase().includes(only)) continue;
    // One after the other: the clipboard is the same for every page.
    tasks.push(async () => {
      await runFlow(browser, server.url, name, "light", 1280);
      await runFlow(browser, server.url, name, "dark", 360);
    });
  }
  if (only === undefined || "real server".includes(only)) {
    product = await prepareProduct();
    tasks.push(() => realFlow(browser, product, "light", 1280));
    tasks.push(() => realFlow(browser, product, "dark", 360));
  }
  if (tasks.length === 0) fail(`no flow has "${only}" in its name`);
  await runAll(tasks);
} catch (error) {
  fail(error instanceof Error ? error.message : String(error));
} finally {
  await browser?.close();
  server.stop();
  await product?.remove();
}

if (failureCount() > 0) {
  console.error(`\n${failureCount()} problem(s) found.`);
  process.exit(1);
}
console.log("\nNo problems found.");
